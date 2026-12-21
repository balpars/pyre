"""Target Builder — plan a lab target from CVE data (and in mock mode, a Target from a fixture).

Flow: CveContext (context.py) → TargetChoice (target_select.py, versions) →
CVE catalog (catalog/targets/<cve>.yaml: port, readiness, canary, verifier) →
TargetPlan. Compose rewriting (lab/compose.py) happens at run time, with the lab network's name.

The target is not built by looking at the PoC. The catalog holds no versions; it holds
only what the CVE data cannot tell.
"""

from __future__ import annotations

import copy
import re
from importlib import resources
from importlib.resources.abc import Traversable
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from . import context, net, target_select
from ._fixtures import load_fixture
from .artifacts import Target
from .catalog import vulhub
from .errors import NotReadyError
from .lab.compose import RewriteResult, Variant, rewrite

DEFAULT_CANARY_DIR = "/pyre-canary"
_RECIPE_MAX_FILES = 40
_RECIPE_MAX_BYTES = 64 * 1024
_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE | re.MULTILINE)


class Readiness(BaseModel):
    kind: Literal["http", "tcp"] = "http"
    path: str = "/"
    expect_status: list[int] = Field(default_factory=lambda: [200])
    timeout_s: float = 180.0


# A data canary's own table: an injection that can read the database can read it.
DEFAULT_CANARY_STATEMENT = (
    "CREATE TABLE IF NOT EXISTS pyre_canary (name VARCHAR(64), secret VARCHAR(64)); "
    "INSERT INTO pyre_canary (name, secret) VALUES ('{name}', '{canary}')"
)
DEFAULT_CANARY_QUERY = "SELECT secret FROM pyre_canary WHERE name = '{name}'"


class Canary(BaseModel):
    """A run-specific token planted on the target side before the PoC runs; seeing it leave
    the target is the proof the exploit read it (`canary_read`).

      file     a file at `path` (`docker cp`, no shell needed in the container); `content` is
               what it holds, the token by default. A bug that discloses only some bytes of a
               file (a parse error that echoes a malformed escape) needs the token inside them.
      sql      a row in the service's database (`engine`, `database`): by default in its own
               table `pyre_canary`, so SQL injection that reads the database shows it; or the
               catalog's own `statement` and `query` (a record behind a login)
      command  any command run in the container with `{canary}` filled in (a record only the
               application can make); `check` prints the token back
    """

    name: str = Field(pattern=r"^[A-Za-z0-9_-]+$")
    kind: Literal["file", "sql", "command"] = "file"
    path: str = ""  # file: where; other kinds: optional label for where it is
    content: str = "{canary}\n"  # file: what it holds
    service: str | None = None  # a helper service to plant it in (default: the target service)
    engine: Literal["mysql", "postgres"] | None = None
    database: str = ""
    statement: str = DEFAULT_CANARY_STATEMENT  # sql: stores '{canary}'
    query: str = DEFAULT_CANARY_QUERY  # sql: reads it back
    command: list[str] = Field(default_factory=list)
    check: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _complete(self) -> Canary:
        if self.kind == "file" and not self.path.startswith("/"):
            raise ValueError(f"canary {self.name}: a file canary needs an absolute path")
        if self.kind == "file" and "{canary}" not in self.content:
            raise ValueError(f"canary {self.name}: the content must hold '{{canary}}'")
        if self.kind == "sql":
            if self.engine is None or not re.fullmatch(r"[A-Za-z0-9_$-]+", self.database):
                raise ValueError(f"canary {self.name}: sql needs engine and database")
            if "{canary}" not in self.statement:
                raise ValueError(f"canary {self.name}: the statement must store '{{canary}}'")
        if self.kind == "command" and not any("{canary}" in a for a in self.command):
            raise ValueError(f"canary {self.name}: the command must use {{canary}}")
        return self

    @property
    def location(self) -> str:
        """Where it is, as shown in evidence (`Observation.canaries` key)."""
        if self.path:
            return self.path
        where = self.service or "target"
        if self.kind == "sql":
            return f"{self.engine}:{where}/{self.database}#{self.name}"
        return f"{where}#{self.name}"


class BenignRequest(BaseModel):
    method: Literal["GET", "HEAD"] = "GET"
    path: str = "/"


class VerifierVariant(BaseModel):
    """Another way to reach the same bug (e.g. the encoding that bypassed an incomplete fix).
    Used by the version sweep and the setup lab test; never by the main verification matrix."""

    name: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    note: str = ""
    requests: list[dict[str, Any]]


class VerifierSpec(BaseModel):
    """Independent verification. While `unset`, the target counts as unverified (→ INCONCLUSIVE)."""

    status: Literal["unset", "defined"] = "unset"
    requests: list[dict[str, Any]] = Field(default_factory=list)
    # For a CVE with no safe single request (memory corruption): the id of a corpus sample, a
    # reviewed public exploit on the exact build it is calibrated for, run as the verifier.
    sample: str = ""
    note: str = ""
    variants: list[VerifierVariant] = Field(default_factory=list)

    @model_validator(mode="after")
    def _one_kind(self) -> VerifierSpec:
        if self.sample and self.requests:
            raise ValueError("a verifier is either requests or a corpus sample, not both")
        return self

    def all_requests(self) -> list[dict[str, Any]]:
        """The main requests and every variant's: one run that tries all known ways in."""
        return [*self.requests, *(r for v in self.variants for r in v.requests)]


class SetupFix(BaseModel):
    """How to add a missing mitigation to the user's file: replace the block, or append it."""

    block: str  # regex (case-insensitive) of the block to replace, e.g. the `<Directory />` block
    replace: str  # the text that goes in its place
    if_missing: Literal["append", "skip"] = "append"  # the block is not in the file at all


class SetupMitigation(BaseModel):
    """A configuration that blocks the CVE, checked in the user's own files (setup check)."""

    name: str
    files: list[str]  # file name patterns to look in, e.g. ["httpd.conf", "*.conf"]
    present: str  # regex (case-insensitive, multiline); a match means the mitigation is there
    # regex: a match AFTER the last `present` match undoes it (e.g. a later <Directory /> block
    # that grants access again; httpd applies the last one), so the mitigation counts as missing
    undone: str | None = None
    advice: str  # what to do when it is missing
    fix: SetupFix | None = None  # a suggested edit of the user's file


class SetupLab(BaseModel):
    """How to rebuild a user's setup in the lab (setup check, level 2): the user's own version of
    the product's image with the user's configuration files copied in at these paths."""

    config_files: dict[str, str] = Field(default_factory=dict)  # file name -> path in the image


class RecipeOverride(BaseModel):
    """This CVE's target is built from a recipe even though its product has ready-made images:
    php2shell needs PHP inside Apache (mod_php), not the product's default image."""

    recipe: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    registry: Literal["npm", "docker"]
    package: str  # npm package, or the image repository whose tags are the versions
    flavor: str = ""  # docker: the tag suffix, e.g. "-apache"
    mitigated: bool = False  # the recipe builds a mitigated variant (PYRE_VARIANT=mitigated)
    # Extra build arguments the recipe reads, e.g. PYRE_PAGE: the page a public exploit was
    # calibrated with (memory corruption: the script's own allocations move heap offsets).
    args: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _own_args(self) -> RecipeOverride:
        for k, v in self.args.items():
            if not re.match(r"^PYRE_[A-Z_]+$", k) or k in ("PYRE_VARIANT", "PYRE_VERSION"):
                raise ValueError(f"recipe build argument {k!r} not allowed")
            if not re.match(r"^[A-Za-z0-9._-]{1,64}$", v):
                raise ValueError(f"invalid value for recipe build argument {k!r}")
        return self


class FirstBoot(BaseModel):
    """Where a slow first boot leaves its work (`lab/first_boot.py`)."""

    data: dict[str, list[str]] = Field(min_length=1)  # service -> directories in it
    # A line in the target's log that says the setup is finished. A service can answer requests
    # before that: a copy taken then would be half a setup, and setup commands running during a
    # detonation look like the exploit's. Every start waits for it. Empty: ready means finished.
    done_log: str = ""

    @field_validator("data")
    @classmethod
    def _plain_paths(cls, data: dict[str, list[str]]) -> dict[str, list[str]]:
        for p in (p for paths in data.values() for p in paths):
            if not re.fullmatch(r"(/[A-Za-z0-9_.-]+)+", p) or ".." in p.split("/"):
                raise ValueError(f"first_boot.data needs plain absolute paths: {p!r}")
        return data


class CatalogEntry(BaseModel):
    service: str | None = None
    recipe: RecipeOverride | None = None
    # Repositories to search for this CVE's images, in place of the product's: Vulhub's GitLab
    # 13.10.1 is sameersbn/gitlab:13.10.1, so the patched control must come from that packaging.
    images: list[str] = Field(default_factory=list)
    # The exact vulnerable version to build, when the public PoCs are tuned to one build (memory
    # corruption: offsets differ between builds). Must be in an affected range.
    vulnerable_version: str | None = None
    port: int
    protocol: Literal["http", "tcp"] = "http"
    readiness: Readiness = Field(default_factory=Readiness)
    service_binaries: list[str] = Field(default_factory=list)
    # A target that sets itself up for minutes boots once; every run starts from its own copy.
    first_boot: FirstBoot | None = None
    canaries: list[Canary] = Field(
        default_factory=lambda: [Canary(name="fs_root", path=f"{DEFAULT_CANARY_DIR}/canary.txt")]
    )
    benign_requests: list[BenignRequest] = Field(default_factory=lambda: [BenignRequest()])
    verifier: VerifierSpec = Field(default_factory=VerifierSpec)
    setup_mitigations: list[SetupMitigation] = Field(default_factory=list)
    setup_lab: SetupLab | None = None
    # Later CVEs that bypassed this one's fix (the Vite @fs chain): their ranges count as already
    # known, so the bypass probe calls a hit there "rediscovered", not new.
    related_cves: list[str] = Field(default_factory=list)


class TargetPlan(BaseModel):
    cve_id: str
    status: Literal["ready", "unresolved"]
    choice: target_select.TargetChoice
    entry: CatalogEntry | None = None
    env: vulhub.VulhubEnv | None = None
    variants: dict[str, str] = Field(default_factory=dict)  # variant -> image
    config_source: str = "default"
    problems: list[str] = Field(default_factory=list)
    # "image": each variant is a different image (CVE targets). "build_arg": one build
    # context, the variant is passed as the PYRE_VARIANT build argument (testbed apps).
    variant_by: Literal["image", "build_arg"] = "image"

    @property
    def verifiable(self) -> bool:
        return self.entry is not None and self.entry.verifier.status == "defined"


def load_catalog_entry(cve_id: str) -> CatalogEntry | None:
    name = f"{context.normalize_cve(cve_id).lower()}.yaml"
    node = resources.files("pyre.catalog").joinpath("targets", name)
    if not node.is_file():
        return None
    return CatalogEntry.model_validate(yaml.safe_load(node.read_text(encoding="utf-8")) or {})


def plan(
    cve_id: str,
    fetcher: net.Fetcher,
    *,
    ctx: context.CveContext | None = None,
    index: vulhub.VulhubIndex | None = None,
) -> TargetPlan:
    ctx = ctx or context.gather(cve_id, fetcher)
    problems: list[str] = []
    envs: list[vulhub.VulhubEnv] = []
    try:
        index = index or vulhub.load_index(fetcher)
        for p in index.paths_for(ctx.cve_id):
            envs.append(vulhub.fetch_env(fetcher, index, p))
    except net.FetchError as exc:
        problems.append(f"Could not read Vulhub: {exc}")
    entry = load_catalog_entry(ctx.cve_id)
    products = target_select.load_products()
    if entry is not None and entry.recipe is not None:
        products = _with_recipe(products, ctx.products, entry.recipe)
    elif entry is not None and entry.images:
        products = _with_images(products, ctx.products, entry.images)
    choice = target_select.choose(
        ctx,
        envs,
        target_select.RegistryVersions(fetcher),
        products=products,
        pin=entry.vulnerable_version if entry is not None else None,
    )
    env = next((e for e in envs if e.source_ref == choice.vulhub_env), None)
    recipe = choice.recipe is not None
    if recipe and entry is not None:
        assert choice.recipe is not None and choice.vulnerable is not None
        env = recipe_env(
            choice.recipe,
            service=entry.service or "target",
            image=choice.vulnerable.image,
            args=entry.recipe.args if entry.recipe is not None else None,
        )

    tp = TargetPlan(
        cve_id=ctx.cve_id,
        status="unresolved",
        choice=choice,
        entry=entry,
        env=env,
        variant_by="build_arg" if recipe else "image",
    )
    problems.extend(choice.reasons if choice.status != "ok" else [])
    if entry is None:
        problems.append(
            f"No entry in the CVE catalog (catalog/targets/{ctx.cve_id.lower()}.yaml): port, "
            "readiness probe and canary locations are unknown."
        )
    if env is None and choice.status == "ok" and not recipe:
        problems.append(
            "No Vulhub environment, so the target uses the official image's default configuration."
        )
    if env is not None and env.missing_build_files:
        problems.append(
            "Files the environment mounts or copies were not downloaded (a denied name, or "
            "binary): " + ", ".join(env.missing_build_files)
        )
    for kind in ("vulnerable", "patched", "mitigated"):
        img = getattr(choice, kind)
        if img is not None:
            tp.variants[kind] = img.image
    tp.config_source = f"recipe:{choice.recipe}" if recipe else env.source_ref if env else "default"
    tp.problems = problems
    if choice.status == "ok" and entry is not None and not (env and env.missing_build_files):
        tp.status = "ready"
    return tp


def _with_recipe(
    products: dict[str, target_select.ProductInfo],
    affected: list[str],
    override: RecipeOverride,
) -> dict[str, target_select.ProductInfo]:
    """The catalog's products, with the CVE's own product built from the entry's recipe."""
    out = dict(products)
    for name in affected:
        if name in out:
            out[name] = target_select.ProductInfo(kind="recipe", **override.model_dump())
            break
    return out


def _with_images(
    products: dict[str, target_select.ProductInfo], affected: list[str], images: list[str]
) -> dict[str, target_select.ProductInfo]:
    """The catalog's products, with the CVE's own product searched in the entry's repositories."""
    out = dict(products)
    for name in affected:
        if name in out:
            out[name] = out[name].model_copy(update={"images": list(images)})
            break
    return out


def recipe_env(
    name: str, *, service: str, image: str, args: dict[str, str] | None = None
) -> vulhub.VulhubEnv:
    """The build context of catalog/recipes/<name>/ as a local environment (text files only)."""
    root = resources.files("pyre.catalog").joinpath("recipes", name)
    if not root.is_dir():
        raise NotReadyError(f"recipe {name!r} not found in catalog/recipes/")
    files = _read_recipe(root)
    if "Dockerfile" not in files:
        raise NotReadyError(f"recipe {name!r} has no Dockerfile")
    compose = {
        "services": {
            service: {
                "build": {"context": ".", "args": {**(args or {}), "PYRE_VARIANT": "vulnerable"}},
                "image": image,
            }
        }
    }
    return vulhub.VulhubEnv(
        path=f"recipes/{name}",
        commit="local",
        files=files,
        compose=compose,
        base_images=_FROM.findall(files["Dockerfile"]),
    )


def _read_recipe(root: Traversable, prefix: str = "") -> dict[str, str]:
    files: dict[str, str] = {}
    for node in sorted(root.iterdir(), key=lambda n: n.name):
        rel = f"{prefix}{node.name}"
        if node.name == "__pycache__":
            continue
        if node.is_dir():
            files.update(_read_recipe(node, f"{rel}/"))
            continue
        data = node.read_bytes()
        if len(data) > _RECIPE_MAX_BYTES:
            raise NotReadyError(f"recipe file {rel} is larger than {_RECIPE_MAX_BYTES} bytes")
        files[rel] = data.decode("utf-8")
    if len(files) > _RECIPE_MAX_FILES:
        raise NotReadyError(f"recipe has more than {_RECIPE_MAX_FILES} files")
    return files


def render_compose(
    tp: TargetPlan, variant: Variant, *, network: str, run_id: str, subnet: str | None = None
) -> RewriteResult:
    """At run time: lab-ready compose and build context for the variant. `subnet` (the lab
    network's) is needed when the environment has several services: they get fixed addresses."""
    if tp.status != "ready" or tp.entry is None:
        raise NotReadyError(f"{tp.cve_id}: target plan not ready: {'; '.join(tp.problems)}")
    if variant not in tp.variants:
        raise NotReadyError(f"{tp.cve_id}: no image for variant '{variant}'")
    vuln = tp.variants["vulnerable"]
    labels = {"pyre.run": run_id, "pyre.role": "target", "pyre.cve": tp.cve_id}
    if tp.env is not None:
        compose, files = tp.env.compose, tp.env.files
        if tp.variant_by == "build_arg":
            compose = _with_variant_build_arg(
                compose, tp.variants[variant], variant, tp.entry.service
            )
    else:
        name = tp.entry.service or "target"
        compose, files = {"services": {name: {"image": vuln}}}, {}
    return rewrite(
        compose,
        files,
        variant=variant,
        service=tp.entry.service,
        vulnerable_image=vuln,
        variant_image=tp.variants[variant],
        network=network,
        labels=labels,
        swap_images=tp.variant_by == "image",
        subnet=subnet,
    )


def _with_variant_build_arg(
    compose: dict[str, Any], image: str, variant: str, service: str | None = None
) -> dict[str, Any]:
    """The built target service (every built one if `service` is None) gets
    PYRE_VARIANT=<variant>, PYRE_VERSION=<the image tag> (a recipe builds that package version;
    testbed apps ignore it) and its variant's image tag. Helper services stay as they are."""
    out = copy.deepcopy(compose)
    for name, svc in (out.get("services") or {}).items():
        build = svc.get("build")
        if build is None or (service is not None and name != service):
            continue
        if isinstance(build, str):
            build = {"context": build}
        args = build.setdefault("args", {})
        args["PYRE_VARIANT"] = variant
        args["PYRE_VERSION"] = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
        svc["build"] = build
        svc["image"] = image
    return out


def build_target(cve_id: str, *, mock: bool = False) -> Target:
    if not mock:
        raise NotReadyError(
            "A live target is set up in the lab (`pyre target up`, or `pyre run` without `--mock`)."
        )
    raw = load_fixture(cve_id)["target"]
    return Target(cve_id=cve_id, **raw)
