"""Target selection — pick vulnerable, patched and mitigation versions FROM THE CVE DATA.

Rule: the target is not built by looking at the PoC.
Versions are computed from the affected ranges and fixes in `CveContext`; Vulhub
is only a CANDIDATE ready-made image/configuration and is rejected if its version
is outside the range.

Selection rules:
  vulnerable  If the Vulhub environment's version is in the affected range, that
              one (the configuration prepared for the vulnerability lives there);
              otherwise the newest version in the range among available image
              tags.
  patched     The FIRST available version above the vulnerable one that falls in
              neither this CVE's range nor the ranges of related "incomplete
              fix" CVEs (41773 -> 2.4.51, because the 2.4.50 fix was incomplete
              / 42013).
  mitigation  If the CVE data ties the vulnerability to a non-default
              configuration and the Vulhub environment sets up that
              configuration with a Dockerfile: same version, unmodified base image.

Every selection carries its reason; these reasons go into the verdict's evidence
bundle.
"""

from __future__ import annotations

import re
from importlib import resources
from typing import Any, Literal, Protocol

import yaml
from packaging.version import Version
from pydantic import BaseModel, Field

from . import net
from .catalog.vulhub import VulhubEnv, image_version
from .context import CveContext, VersionRange, parse_version

DOCKERHUB_TAGS = "https://hub.docker.com/v2/repositories/{repo}/tags?page_size=100"
NPM_PACKAGE = "https://registry.npmjs.org/{package}"
# The abbreviated package document: versions without readmes (still several MB for big packages).
NPM_ACCEPT = {"Accept": "application/vnd.npm.install-v1+json"}
RECIPE_REPO = "pyre-recipe"
_MAX_TAG_PAGES = 15
_SEMVER_TAG = re.compile(r"^\d+(?:\.\d+)+$")
# A version tag with an image flavor: "7.2.10-fpm" -> ("7.2.10", "-fpm"); the patched image must
# be the same flavor (a php-fpm backend behind nginx is not interchangeable with the CLI image).
_FLAVORED_TAG = re.compile(r"^(\d+(?:\.\d+)+)((?:-[A-Za-z][A-Za-z0-9.]*)*)$")
# The Hub listing stops after 10 pages, newest first; the registry API lists every tag.
REGISTRY_TOKEN = (
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
)
REGISTRY_TAGS = "https://registry-1.docker.io/v2/{repo}/tags/list"


ProductKind = Literal["service", "library", "recipe"]


class ProductInfo(BaseModel):
    kind: ProductKind
    images: list[str] = Field(default_factory=list)
    # kind "recipe": PYRE builds the target from catalog/recipes/<recipe>/ with the package version.
    # registry "npm": `next` releases; "docker": the tags of an image repository with one flavor
    # (`library/php` + `-apache`: the recipe builds FROM php:<version>-apache).
    registry: Literal["npm", "docker"] | None = None
    package: str | None = None
    flavor: str = ""
    recipe: str | None = Field(default=None, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    # the recipe also builds a mitigated variant: the vulnerable version, PYRE_VARIANT=mitigated
    mitigated: bool = False
    # kind "service": the tag suffix of a repository whose version tags all carry one (the
    # official GitLab image is gitlab/gitlab-ce:19.3.2-ce.0; Vulhub's is vulhub/gitlab:19.3.1).
    # Other repositories search with the vulnerable image's own flavor.
    image_flavors: dict[str, str] = Field(default_factory=dict)

    @property
    def version_source(self) -> str:
        """The repository whose versions are searched: `npm:<package>` or
        `docker:<repo>#<flavor>`."""
        if self.registry == "docker":
            return f"docker:{self.package}#{self.flavor}"
        return f"{self.registry}:{self.package}"


class ImageChoice(BaseModel):
    image: str  # docker reference, e.g. "httpd:2.4.51" or "vulhub/httpd:2.4.49"
    version: str
    flavor: str = ""  # the tag's suffix after the version, e.g. "-fpm"
    source: Literal["vulhub", "registry", "recipe"]
    reason: str


class TargetChoice(BaseModel):
    cve_id: str
    product: str | None = None
    product_kind: ProductKind | None = None
    status: Literal["ok", "unresolved"] = "unresolved"
    vulnerable: ImageChoice | None = None
    patched: ImageChoice | None = None
    mitigated: ImageChoice | None = None
    vulhub_env: str | None = None  # source_ref; the configuration comes from here
    recipe: str | None = None  # kind "recipe": catalog/recipes/<recipe>/ builds every variant
    reasons: list[str] = Field(default_factory=list)
    rejected: list[str] = Field(default_factory=list)


class TagSource(Protocol):
    def versions(self, repo: str, flavor: str = "") -> list[str]: ...


def split_tag(tag: str) -> tuple[str, str] | None:
    """'7.2.10-fpm' -> ('7.2.10', '-fpm'); '2.4.49' -> ('2.4.49', ''); 'latest' -> None."""
    m = _FLAVORED_TAG.match(tag)
    return (m.group(1), m.group(2)) if m else None


class DockerHubTags:
    """Version tags of a Docker Hub repository, by flavor ('' = plain tags such as 2.4.51)."""

    def __init__(self, fetcher: net.Fetcher) -> None:
        self.fetcher = fetcher
        self._cache: dict[str, list[str]] = {}

    def versions(self, repo: str, flavor: str = "") -> list[str]:
        found = {
            parts[0]
            for t in self.tags(repo)
            if (parts := split_tag(t)) is not None and parts[1] == flavor
        }
        return sorted(found, key=lambda s: parse_version(s) or Version("0"))

    def tags(self, repo: str) -> list[str]:
        if repo not in self._cache:
            self._cache[repo] = self._list(repo)
        return self._cache[repo]

    def _list(self, repo: str) -> list[str]:
        tags: list[str] = []
        url: str | None = DOCKERHUB_TAGS.format(repo=repo)
        pages = 0
        try:
            while url and pages < _MAX_TAG_PAGES:
                data = net.get_json(self.fetcher, url, source="dockerhub")
                tags.extend(t["name"] for t in data.get("results", []))
                url = data.get("next")
                pages += 1
        except net.FetchNotFound:
            return []
        except net.FetchError:
            if not pages:
                raise
            url = url or "truncated"  # the Hub refuses pages past its limit
        return self._registry(repo) if url else tags

    def _registry(self, repo: str) -> list[str]:
        token = net.get_json(self.fetcher, REGISTRY_TOKEN.format(repo=repo), source="dockerhub")
        data = net.get_json(
            self.fetcher,
            REGISTRY_TAGS.format(repo=repo),
            source="dockerhub",
            headers={"Authorization": f"Bearer {token['token']}"},
        )
        return list(data.get("tags") or [])


class NpmVersions:
    """Stable release versions (X.Y.Z, no pre-releases) of an npm package."""

    def __init__(self, fetcher: net.Fetcher) -> None:
        self.fetcher = fetcher
        self._cache: dict[str, list[str]] = {}

    def versions(self, package: str, flavor: str = "") -> list[str]:
        if package not in self._cache:
            try:
                data = net.get_json(
                    self.fetcher,
                    NPM_PACKAGE.format(package=package),
                    source="npm",
                    headers=NPM_ACCEPT,
                )
                found = list((data.get("versions") or {}).keys())
            except net.FetchNotFound:
                found = []
            self._cache[package] = sorted(
                {v for v in found if _SEMVER_TAG.match(v)},
                key=lambda s: parse_version(s) or Version("0"),
            )
        return self._cache[package]


class RegistryVersions:
    """Versions from the registry the repository names: `npm:<package>` or a Docker Hub repo."""

    def __init__(self, fetcher: net.Fetcher) -> None:
        self.docker = DockerHubTags(fetcher)
        self.npm = NpmVersions(fetcher)

    def versions(self, repo: str, flavor: str = "") -> list[str]:
        if repo.startswith("npm:"):
            return self.npm.versions(repo.removeprefix("npm:"))
        if repo.startswith("docker:"):
            repo, _, flavor = repo.removeprefix("docker:").partition("#")
        return self.docker.versions(repo, flavor)


def recipe_image(recipe: str, version: str, variant: str = "") -> str:
    """The image a recipe builds; the mitigated variant gets its own repository so that the
    tag stays the version (it becomes the PYRE_VERSION build argument)."""
    name = f"{recipe}-{variant}" if variant else recipe
    return f"{RECIPE_REPO}/{name}:{version}"


def load_products() -> dict[str, ProductInfo]:
    text = resources.files("pyre.catalog").joinpath("products.yaml").read_text(encoding="utf-8")
    raw: dict[str, Any] = yaml.safe_load(text) or {}
    return {k: ProductInfo.model_validate(v) for k, v in raw.items()}


def docker_ref(repo: str, version: str) -> str:
    return f"{repo.removeprefix('library/')}:{version}"


def _in_any(version: str, ranges: list[VersionRange]) -> bool:
    return any(r.contains(version) for r in ranges)


def _full(versions: list[str], like: str | None) -> list[str]:
    """Drop floating tags (e.g. '2.4', '1.3'): same part count as the reference if possible."""
    if like is None:
        return versions
    n = like.count(".")
    exact = [v for v in versions if v.count(".") == n]
    return exact or versions


def choose(
    ctx: CveContext,
    envs: list[VulhubEnv],
    tags: TagSource,
    products: dict[str, ProductInfo] | None = None,
    pin: str | None = None,
) -> TargetChoice:
    """`pin`: the exact vulnerable version to use (the build a public PoC was tuned for); it
    must be in an affected range. The patched choice still follows the real ranges."""
    products = products if products is not None else load_products()
    tc = TargetChoice(cve_id=ctx.cve_id)

    product = next((p for p in ctx.products if p in products), None)
    if product is None:
        tc.reasons.append(
            f"None of the affected products is in the product catalog: "
            f"{', '.join(ctx.products) or '-'}"
        )
        return tc
    info = products[product]
    tc.product, tc.product_kind = product, info.kind
    own = ctx.ranges_for(product)
    if info.kind == "library":
        tc.reasons.append(
            f"{product} is a library. The target is an application that ships it and must be "
            "defined in the CVE catalog (catalog/targets/<cve>.yaml)."
        )
        return tc
    if not own:
        tc.reasons.append(f"No affected version range for {product}, so PYRE cannot choose a target.")
        return tc
    if info.kind == "recipe":
        return _choose_recipe(tc, ctx, info, own, tags, pin)

    incomplete = [
        r
        for rel in ctx.related
        if rel.relation == "incomplete_fix_of"
        for r in rel.affected
        if r.product == product
    ]

    # ---- vulnerable
    vuln = None if pin else _vulnerable_from_vulhub(tc, envs, info, own)
    if vuln is None:
        vuln = _vulnerable_from_registry(info, own, tags, pin)
    if vuln is None:
        tc.reasons.append(
            "No version in the affected range has an image: " + "; ".join(r.describe() for r in own)
        )
        return tc
    tc.vulnerable = vuln

    # ---- patched
    tc.patched = _patched(product, info, own, incomplete, vuln, tags, ctx)
    if tc.patched is None:
        tc.reasons.append("No image found for a patched version, so no patched comparison.")

    # ---- mitigation
    tc.mitigated = _mitigated(ctx, envs, vuln, tc)

    tc.status = "ok"
    return tc


def _choose_recipe(
    tc: TargetChoice,
    ctx: CveContext,
    info: ProductInfo,
    own: list[VersionRange],
    tags: TagSource,
    pin: str | None = None,
) -> TargetChoice:
    """A framework with no ready-made image: the versions come from its package registry, chosen
    by the same rules as image tags; PYRE builds each variant from the recipe."""
    assert tc.product is not None and info.recipe is not None
    if info.registry is None or info.package is None:
        tc.reasons.append(f"{tc.product}: the recipe entry needs `registry` and `package`.")
        return tc
    src = info.model_copy(update={"images": [info.version_source]})
    vuln = _vulnerable_from_registry(src, own, tags, pin)
    if vuln is None:
        tc.reasons.append(
            f"No {info.version_source} release {pin or ''} in the affected range: "
            + "; ".join(r.describe() for r in own)
        )
        return tc
    tc.recipe = info.recipe
    tc.vulnerable = _as_recipe(vuln, info)
    incomplete = [
        r
        for rel in ctx.related
        if rel.relation == "incomplete_fix_of"
        for r in rel.affected
        if r.product == tc.product
    ]
    patched = _patched(tc.product, src, own, incomplete, vuln, tags, ctx)
    if patched is None:
        tc.reasons.append("No patched release found, so no patched comparison.")
    else:
        tc.patched = _as_recipe(patched, info)
    if info.mitigated:
        tc.mitigated = ImageChoice(
            image=recipe_image(info.recipe, vuln.version, "mitigated"),
            version=vuln.version,
            source="recipe",
            reason=f"The vulnerable {info.package} {vuln.version} built from recipe "
            f"{info.recipe!r} with its mitigation (PYRE_VARIANT=mitigated).",
        )
    tc.status = "ok"
    return tc


def _as_recipe(choice: ImageChoice, info: ProductInfo) -> ImageChoice:
    assert info.recipe is not None
    return ImageChoice(
        image=recipe_image(info.recipe, choice.version),
        version=choice.version,
        source="recipe",
        reason=f"{choice.reason.replace(f'among {info.version_source} tags', f'among {info.package} releases on {info.registry}')} Built from recipe {info.recipe!r} with "
        f"{info.package}@{choice.version}.",
    )


def _vulnerable_from_vulhub(
    tc: TargetChoice, envs: list[VulhubEnv], info: ProductInfo, own: list[VersionRange]
) -> ImageChoice | None:
    for env in envs:
        refs = env.base_images + [s.image for s in env.services if s.image]
        for ref in refs:
            repo, tag = image_version(ref)
            parts = split_tag(tag) if tag else None
            if parts is None or (repo not in info.images and f"library/{repo}" not in info.images):
                continue
            ver, flavor = parts
            if _in_any(ver, own):
                tc.vulhub_env = env.source_ref
                return ImageChoice(
                    image=ref,
                    version=ver,
                    flavor=flavor,
                    source="vulhub",
                    reason=f"Vulhub environment {env.path} uses {ver}, "
                    f"in the affected range ({'; '.join(r.describe() for r in own)}).",
                )
            tc.rejected.append(
                f"Vulhub environment {env.path} rejected: {ver} is not in the affected range "
                f"({'; '.join(r.describe() for r in own)})."
            )
    return None


def _vulnerable_from_registry(
    info: ProductInfo, own: list[VersionRange], tags: TagSource, pin: str | None = None
) -> ImageChoice | None:
    for repo in info.images:
        flavor = info.image_flavors.get(repo, "")
        inside = [v for v in tags.versions(repo, flavor) if _in_any(v, own)]
        inside = _full(inside, max(inside, key=lambda s: s.count("."), default=None))
        if pin is not None:
            inside = [v for v in inside if v == pin]
        if inside:
            v = inside[-1]
            reason = (
                f"The pinned version {v} (catalog: the build the PoC is tuned for), in the "
                f"affected range among {repo} tags."
                if pin
                else f"Newest version in the affected range among {repo} tags: {v}."
            )
            return ImageChoice(
                image=docker_ref(repo, v + flavor),
                version=v,
                flavor=flavor,
                source="registry",
                reason=reason,
            )
    return None


def _patched(
    product: str,
    info: ProductInfo,
    own: list[VersionRange],
    incomplete: list[VersionRange],
    vuln: ImageChoice,
    tags: TagSource,
    ctx: CveContext,
) -> ImageChoice | None:
    base = parse_version(vuln.version)
    if base is None:
        return None
    all_ranges = own + incomplete
    stated = ctx.fixed_versions.get(product, [])
    best: tuple[Version, str, str, str] | None = None
    for repo in info.images:
        flavor = info.image_flavors.get(repo, vuln.flavor)
        cands = [
            v
            for v in _full(tags.versions(repo, flavor), vuln.version)
            if (pv := parse_version(v)) is not None and pv > base and not _in_any(v, all_ranges)
        ]
        if not cands:
            continue
        v = cands[0]
        pv = parse_version(v)
        assert pv is not None
        if best is None or pv < best[0]:
            best = (pv, repo, v, flavor)
    if best is None:
        return None
    _pv, repo, v, flavor = best
    why = [f"First available version above {vuln.version} that is in no affected range: {v}."]
    if flavor != vuln.flavor:
        why.append(f"{repo} tags its versions with {flavor!r}.")
    elif vuln.flavor:
        why.append(f"Same image flavor as the vulnerable one ({vuln.flavor}).")
    if incomplete:
        rel = sorted({r.describe() for r in incomplete})
        why.append(f"Ranges of related incomplete-fix CVEs were also excluded: {'; '.join(rel)}.")
    if stated and v not in stated:
        why.append(f"Fixed versions stated in the CVE: {', '.join(stated)}.")
    return ImageChoice(
        image=docker_ref(repo, v + flavor),
        version=v,
        flavor=flavor,
        source="registry",
        reason=" ".join(why),
    )


_CONFIG_DEPENDENT = re.compile(
    r"default configuration|not protected|non-default|(?:are|is) (?:also )?enabled", re.IGNORECASE
)


def _mitigated(
    ctx: CveContext, envs: list[VulhubEnv], vuln: ImageChoice, tc: TargetChoice
) -> ImageChoice | None:
    if vuln.source != "vulhub":
        return None
    notes = [m for m in ctx.mitigations if _CONFIG_DEPENDENT.search(m)]
    if not notes:
        return None
    env = next((e for e in envs if e.source_ref == tc.vulhub_env), None)
    if env is None or not any(n.lower().startswith("dockerfile") for n in env.files):
        return None
    if vuln.image not in env.base_images:
        return None
    return ImageChoice(
        image=vuln.image,
        version=vuln.version,
        source="vulhub",
        reason=(
            "The CVE ties the vulnerability to a non-default configuration "
            f'("{notes[0][:120]}"). Vulhub sets up that configuration in its Dockerfile. '
            "Mitigation target: same version, unmodified base image."
        ),
    )
