"""Setup check: is the user's own setup affected by a CVE, and how to fix it?

The user gives their files (Dockerfile, docker-compose.yml, package.json, package-lock.json,
server configuration such as httpd.conf). PYRE reads them, never runs them, and answers per CVE:

  affected      a component's version is in the CVE's affected range and no mitigation was found
  mitigated     the version is affected, but the configuration has the CVE's mitigation
  not_affected  every relevant component is outside the affected ranges
  unknown       nothing relevant could be read (no matching component, or versions not pinned)

Every finding cites `file:line`. The upgrade target is the first released version above the
user's that is in no affected range (related incomplete-fix CVEs included), as in target
selection. Mitigation rules are CVE-specific and live in the catalog (`setup_mitigations`).

Every answer names its source: the advisory (versions compared with the CVE's affected ranges),
the configuration (a catalog mitigation rule matched in the user's file) or, after the optional
lab test (`lab/setup_lab.py`), the lab. The advisory is trusted by default; the lab test confirms.

It also suggests the edits, as diffs of the user's own files: the upgrade (the version on the
line that pins it) and, where the catalog has a `fix` for a missing mitigation, the config change.

Mechanical and offline apart from the registry version lists (only package names leave the
machine); the files are processed in memory and never stored.
"""

from __future__ import annotations

import difflib
import fnmatch
import json
import re
from importlib import resources
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from .context import CveContext, VersionRange, parse_version
from .errors import InputError
from .target_builder import CatalogEntry, SetupMitigation
from .target_select import TagSource, load_products

MAX_FILES = 12
MAX_FILE_BYTES = 256 * 1024
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SEMVER = re.compile(r"^v?(\d+(?:\.\d+)+)")
_EXACT_NPM = re.compile(r"^=?v?(\d+\.\d+\.\d+)$")

Status = Literal["affected", "mitigated", "not_affected", "unknown"]


class SetupFile(BaseModel):
    name: str
    text: str


class Component(BaseModel):
    product: str  # CPE "vendor:product"
    kind: Literal["image", "npm"]
    name: str  # image repository ("library/httpd") or npm package name
    version: str | None  # exact version; None when the file does not pin one
    spec: str  # as written in the file
    where: str  # file:line
    tag_suffix: str = ""  # image tags: what follows the version, e.g. "-fpm"

    @property
    def label(self) -> str:
        return self.name.removeprefix("library/")


class Finding(BaseModel):
    kind: Literal[
        "affected_version",
        "fixed_version",
        "related_cve",
        "not_pinned",
        "mitigation_present",
        "mitigation_missing",
        "config_not_checked",
    ]
    where: str
    detail: str


class Advice(BaseModel):
    kind: Literal["upgrade", "mitigate", "pin", "upload"]
    text: str


class Upgrade(BaseModel):
    """An affected pin and the first release to move it to (the data behind the advice)."""

    where: str  # file:line of the pin
    name: str  # image repository or npm package
    current: str
    target: str


class Edit(BaseModel):
    """A suggested change to one of the user's files: the whole new text and its diff."""

    file: str
    kind: Literal["upgrade", "mitigate"]
    why: str
    new_text: str
    diff: str


# What each status rests on, for the answer's heading. "Lab" replaces these after a lab test.
STATUS_LABEL: dict[str, str] = {
    "affected": "Affected (per the advisory)",
    "mitigated": "Mitigated (per your configuration)",
    "not_affected": "Not affected (per the advisory)",
    "unknown": "Unknown",
}


class SetupReport(BaseModel):
    cve_id: str
    status: Status
    summary: str
    files: list[str]
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    advice: list[Advice] = Field(default_factory=list)
    edits: list[Edit] = Field(default_factory=list)
    upgrades: list[Upgrade] = Field(default_factory=list)
    lab_proven: bool = False  # level 2: the setup was built and the verifier ran against it

    @property
    def label(self) -> str:
        return STATUS_LABEL[self.status]

    @property
    def basis(self) -> str:
        """One line on what the answer rests on and what was not done."""
        if self.status == "unknown":
            return "Nothing in the files could be compared with the advisory."
        if self.status == "mitigated":
            return (
                "The version is in the advisory's affected range, and your configuration has the "
                "CVE's mitigation. Read from your files, not tested in the lab."
            )
        return "Versions compared with the advisory's affected ranges. Not tested in the lab."


# ---------------------------------------------------------------------------- input


def validate_files(files: list[SetupFile]) -> list[SetupFile]:
    if not files:
        raise InputError("no files given")
    if len(files) > MAX_FILES:
        raise InputError(f"at most {MAX_FILES} files")
    seen: set[str] = set()
    for f in files:
        if not _NAME.match(f.name):
            raise InputError(f"invalid file name: {f.name[:60]!r}")
        if f.name in seen:
            raise InputError(f"file given twice: {f.name}")
        seen.add(f.name)
        if len(f.text.encode("utf-8")) > MAX_FILE_BYTES:
            raise InputError(f"{f.name}: larger than {MAX_FILE_BYTES // 1024} KB")
    return files


# ---------------------------------------------------------------------------- product names


def package_products() -> dict[str, str]:
    """`npm:<package>` and `image:<repo>` → CPE product, from products.yaml and packages.yaml."""
    out: dict[str, str] = {}
    for product, info in load_products().items():
        for repo in info.images:
            out[f"image:{_repo(repo)}"] = product
        if info.registry == "npm" and info.package:
            out[f"npm:{info.package}"] = product
    text = resources.files("pyre.catalog").joinpath("packages.yaml").read_text(encoding="utf-8")
    for eco, names in (yaml.safe_load(text) or {}).items():
        for name, product in (names or {}).items():
            out[f"{eco}:{_repo(name) if eco == 'image' else name}"] = product
    return out


def _repo(ref: str) -> str:
    """docker.io/library/httpd, library/httpd, httpd → library/httpd."""
    ref = ref.removeprefix("docker.io/").removeprefix("index.docker.io/")
    return ref if "/" in ref else f"library/{ref}"


# ---------------------------------------------------------------------------- parsers


_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)
_ARG = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", re.IGNORECASE)
_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*['\"]?([^'\"\s#]+)")
_NPM_INSTALL = re.compile(r"\bnpm\s+(?:install|i|add)\b([^&|;]*)")
_NPM_SPEC = re.compile(r"(?<![\w@/-])(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)@([\w.^~<>=*-]+)")


def _image(ref: str, where: str, known: dict[str, str]) -> Component | None:
    ref = ref.split("@", 1)[0]  # a digest pins bytes, not a version we can compare
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "latest")
    repo = _repo(name)
    product = known.get(f"image:{repo}")
    if product is None:
        return None
    m = _SEMVER.match(tag)
    full = m is not None and m.group(1).count(".") >= 2
    return Component(
        product=product,
        kind="image",
        name=repo,
        version=m.group(1) if m and full else None,
        spec=f"{name}:{tag}",
        where=where,
        tag_suffix=tag[m.end() :] if m and full else "",
    )


def parse_dockerfile(f: SetupFile, known: dict[str, str]) -> list[Component]:
    args: dict[str, str] = {}
    out: list[Component] = []
    for n, line in enumerate(f.text.splitlines(), 1):
        if m := _ARG.match(line):
            args[m.group(1)] = m.group(2).strip("'\"")
        if m := _FROM.match(line):
            ref = re.sub(
                r"\$\{?([A-Za-z_]\w*)\}?", lambda a: args.get(a.group(1), a.group(0)), m.group(1)
            )
            if c := _image(ref, f"{f.name}:{n}", known):
                out.append(c)
        for m in _NPM_INSTALL.finditer(line):
            out += _npm_specs(m.group(1), f"{f.name}:{n}", known)
    return out


def parse_compose(f: SetupFile, known: dict[str, str]) -> list[Component]:
    out = []
    for n, line in enumerate(f.text.splitlines(), 1):
        if (m := _COMPOSE_IMAGE.match(line)) and (c := _image(m.group(1), f"{f.name}:{n}", known)):
            out.append(c)
    return out


def _npm_specs(text: str, where: str, known: dict[str, str]) -> list[Component]:
    out = []
    for m in _NPM_SPEC.finditer(text):
        name, spec = m.group(1), m.group(2)
        if (product := known.get(f"npm:{name}")) is not None:
            exact = _EXACT_NPM.match(spec)
            out.append(
                Component(
                    product=product,
                    kind="npm",
                    name=name,
                    version=exact.group(1) if exact else None,
                    spec=f"{name}@{spec}",
                    where=where,
                )
            )
    return out


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def parse_package_json(f: SetupFile, known: dict[str, str]) -> list[Component]:
    try:
        data = json.loads(f.text)
    except ValueError as exc:
        raise InputError(f"{f.name}: not valid JSON") from exc
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if (product := known.get(f"npm:{name}")) is None:
                continue
            exact = _EXACT_NPM.match(str(spec))
            out.append(
                Component(
                    product=product,
                    kind="npm",
                    name=name,
                    version=exact.group(1) if exact else None,
                    spec=f"{name}@{spec}",
                    where=f"{f.name}:{_line_of(f.text, chr(34) + name + chr(34))}",
                )
            )
    return out


def parse_package_lock(f: SetupFile, known: dict[str, str]) -> list[Component]:
    try:
        data = json.loads(f.text)
    except ValueError as exc:
        raise InputError(f"{f.name}: not valid JSON") from exc
    found: dict[str, str] = {}
    for path, meta in (data.get("packages") or {}).items():  # lockfile v2/v3
        if path.startswith("node_modules/") and isinstance(meta, dict) and "version" in meta:
            found.setdefault(path.rsplit("node_modules/", 1)[-1], str(meta["version"]))
    for name, meta in (data.get("dependencies") or {}).items():  # lockfile v1
        if isinstance(meta, dict) and "version" in meta:
            found.setdefault(name, str(meta["version"]))
    out = []
    for name, version in sorted(found.items()):
        if (product := known.get(f"npm:{name}")) is not None:
            out.append(
                Component(
                    product=product,
                    kind="npm",
                    name=name,
                    version=version,
                    spec=f"{name}@{version} (locked)",
                    where=f"{f.name}:{_line_of(f.text, 'node_modules/' + name + chr(34))}",
                )
            )
    return out


def components(files: list[SetupFile]) -> list[Component]:
    known = package_products()
    out: list[Component] = []
    for f in files:
        low = f.name.lower()
        if low == "package-lock.json" or low == "npm-shrinkwrap.json":
            out += parse_package_lock(f, known)
        elif low == "package.json":
            out += parse_package_json(f, known)
        elif low.startswith(("docker-compose", "compose")) and low.endswith((".yml", ".yaml")):
            out += parse_compose(f, known)
        elif low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
            out += parse_dockerfile(f, known)
    # A lockfile is the truth for npm: drop package.json ranges it resolves.
    locked = {c.name for c in out if c.kind == "npm" and c.spec.endswith("(locked)")}
    return [c for c in out if not (c.kind == "npm" and c.name in locked and c.version is None)]


# ---------------------------------------------------------------------------- suggested edits


def _diff(name: str, old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True), f"a/{name}", f"b/{name}"
        )
    )


def _bump(text: str, where_line: int, old: str, new: str) -> str | None:
    """`text` with the version `old` replaced by `new` on the line that pins it, or on the `ARG`
    line above it when the pin is a build argument (`FROM httpd:${V}`). None if not found."""
    lines = text.splitlines(keepends=True)
    idx = where_line - 1
    if not 0 <= idx < len(lines):
        return None
    pat = re.compile(rf"(?<![\w.]){re.escape(old)}(?![\w.])")
    if pat.search(lines[idx]):
        lines[idx] = pat.sub(new, lines[idx], count=1)
        return "".join(lines)
    for j in range(idx - 1, -1, -1):
        if _ARG.match(lines[j]) and pat.search(lines[j]):
            lines[j] = pat.sub(new, lines[j], count=1)
            return "".join(lines)
    return None


def upgrade_edits(files: list[SetupFile], upgrades: list[tuple[Component, str]]) -> list[Edit]:
    """One edit per file: every affected pin in it moved to its upgrade target. A lockfile is not
    edited by hand (npm rewrites it); the advice names the install command instead."""
    by_name = {f.name: f for f in files}
    texts: dict[str, str] = {}
    why: dict[str, list[str]] = {}
    for c, target in upgrades:
        name, _, line = c.where.rpartition(":")
        if name not in by_name or name.lower() in ("package-lock.json", "npm-shrinkwrap.json"):
            continue
        new = _bump(texts.get(name, by_name[name].text), int(line), c.version or "", target)
        if new is not None:
            texts[name] = new
            why.setdefault(name, []).append(f"{c.label} {c.version} → {target}")
    return [
        Edit(
            file=name,
            kind="upgrade",
            why="Upgrade " + ", ".join(why[name]),
            new_text=text,
            diff=_diff(name, by_name[name].text, text),
        )
        for name, text in texts.items()
        if text != by_name[name].text
    ]


def mitigation_edit(rule: SetupMitigation, files: list[SetupFile]) -> Edit | None:
    """The rule's `fix` applied to the first of the user's files it covers (patterns in order)."""
    if rule.fix is None:
        return None
    target = next(
        (f for g in rule.files for f in files if fnmatch.fnmatch(f.name, g)),
        None,
    )
    if target is None:
        return None
    text = target.text
    if re.search(rule.fix.block, text, re.IGNORECASE):  # every such block: a later one wins
        replace = rule.fix.replace
        new = re.sub(rule.fix.block, lambda _m: replace, text, flags=re.IGNORECASE)
    elif rule.fix.if_missing == "append":
        new = text + ("" if text.endswith("\n") or not text else "\n") + rule.fix.replace + "\n"
    else:
        return None
    if new == text:
        return None
    return Edit(
        file=target.name,
        kind="mitigate",
        why=f"Add the mitigation: {rule.name}",
        new_text=new,
        diff=_diff(target.name, text, new),
    )


# ---------------------------------------------------------------------------- the check


def _in(version: str, ranges: list[VersionRange]) -> bool:
    return any(r.contains(version) for r in ranges)


def first_fixed(
    current: str, ranges: list[VersionRange], available: list[str], stated: list[str]
) -> str | None:
    """The first version above `current` that is in no affected range: from the registry's
    list when there is one, otherwise from the versions the CVE names as fixed."""
    base = parse_version(current)
    if base is None:
        return None
    parts = current.count(".")
    pool = [v for v in available if v.count(".") == parts] or available or stated
    cands = sorted(
        (pv, v)
        for v in pool
        if (pv := parse_version(v)) is not None and pv > base and not _in(v, ranges)
    )
    return cands[0][1] if cands else None


def _mitigations(
    rules: list[SetupMitigation], files: list[SetupFile]
) -> tuple[list[Finding], list[SetupMitigation]]:
    """Findings for each rule, and the rules whose files were not given (not checked)."""
    findings: list[Finding] = []
    unchecked: list[SetupMitigation] = []
    for rule in rules:
        targets = [f for f in files if any(fnmatch.fnmatch(f.name, g) for g in rule.files)]
        if not targets:
            unchecked.append(rule)
            continue
        hit = undone = None
        flags = re.IGNORECASE | re.MULTILINE
        for f in targets:
            found = list(re.finditer(rule.present, f.text, flags))
            if not found:
                continue
            last = found[-1]
            later = (
                [u for u in re.finditer(rule.undone, f.text, flags) if u.start() > last.start()]
                if rule.undone
                else []
            )
            if later:
                undone = (
                    f"{f.name}:{_line_at(f.text, later[-1].start())}",
                    _line_at(f.text, last.start()),
                )
                continue
            hit = f"{f.name}:{_line_at(f.text, last.start())}"
            break
        if hit:
            findings.append(Finding(kind="mitigation_present", where=hit, detail=rule.name))
        elif undone:
            findings.append(
                Finding(
                    kind="mitigation_missing",
                    where=undone[0],
                    detail=f"undone: {rule.name} (line {undone[1]}) is overridden by a later block",
                )
            )
        else:
            where = ", ".join(f.name for f in targets)
            findings.append(
                Finding(kind="mitigation_missing", where=where, detail=f"not found: {rule.name}")
            )
    return findings, unchecked


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def check(
    ctx: CveContext,
    files: list[SetupFile],
    *,
    entry: CatalogEntry | None,
    versions: TagSource | None = None,
) -> SetupReport:
    files = validate_files(files)
    report = SetupReport(
        cve_id=ctx.cve_id, status="unknown", summary="", files=[f.name for f in files]
    )
    found = components(files)
    relevant = [c for c in found if ctx.ranges_for(c.product)]
    report.components = relevant
    if not relevant:
        names = ", ".join(ctx.products) or "-"
        report.summary = f"None of the files names an affected product ({names})."
        report.advice.append(
            Advice(
                kind="upload",
                text="Upload the files that pin the product's version: the Dockerfile or "
                "compose file that names its image, or package-lock.json.",
            )
        )
        return report

    affected: list[Component] = []
    upgrades: list[tuple[Component, str]] = []
    for c in relevant:
        own = ctx.ranges_for(c.product)
        incomplete = [
            r
            for rel in ctx.related
            if rel.relation == "incomplete_fix_of"
            for r in rel.affected
            if r.product == c.product
        ]
        if c.version is None:
            report.findings.append(
                Finding(
                    kind="not_pinned",
                    where=c.where,
                    detail=f"{c.spec.removeprefix('library/')}: no exact version, so it cannot be compared",
                )
            )
            report.advice.append(
                Advice(
                    kind="pin",
                    text=f"Pin {c.label} to an exact version ({c.where}), or upload the lockfile.",
                )
            )
            continue
        matched = [r.describe() for r in own if r.contains(c.version)]
        if matched:
            affected.append(c)
            report.findings.append(
                Finding(
                    kind="affected_version",
                    where=c.where,
                    detail=f"{c.label} {c.version} is in the affected range {matched[0]}",
                )
            )
        else:
            report.findings.append(
                Finding(
                    kind="fixed_version",
                    where=c.where,
                    detail=f"{c.label} {c.version} is outside all {len(own)} affected range(s)",
                )
            )
        for rel in [] if matched else ctx.related:
            if rel.relation == "incomplete_fix_of" and _in(c.version, [
                r for r in rel.affected if r.product == c.product
            ]):  # fmt: skip
                report.findings.append(
                    Finding(
                        kind="related_cve",
                        where=c.where,
                        detail=f"{c.label} {c.version} is affected by {rel.cve_id}, "
                        f"the incomplete fix of {ctx.cve_id}",
                    )
                )
                if c not in affected:
                    affected.append(c)
        if c in affected:
            repo = f"npm:{c.name}" if c.kind == "npm" else c.name
            available = versions.versions(repo) if versions is not None else []
            target = first_fixed(
                c.version, own + incomplete, available, ctx.fixed_versions.get(c.product, [])
            )
            if target:
                upgrades.append((c, target))
                report.upgrades.append(
                    Upgrade(where=c.where, name=c.name, current=c.version, target=target)
                )
                new = f"{c.label}:{target}{c.tag_suffix}"
                how = f"`{new}`" if c.kind == "image" else f"`{c.name}@{target}`"
                report.advice.append(
                    Advice(
                        kind="upgrade",
                        text=f"Upgrade {c.label} {c.version} → {target} ({c.where}): {how}, the "
                        "first release in no affected range"
                        + (" (related incomplete-fix CVEs included)." if incomplete else "."),
                    )
                )
            else:
                stated = ", ".join(ctx.fixed_versions.get(c.product, [])) or "see the advisory"
                report.advice.append(
                    Advice(kind="upgrade", text=f"Upgrade {c.label} to a fixed release: {stated}.")
                )

    report.edits = upgrade_edits(files, upgrades)
    rules = entry.setup_mitigations if entry is not None else []
    if affected and rules:
        mit, unchecked = _mitigations(rules, files)
        report.findings += mit
        for rule in rules:
            missing = any(f.kind == "mitigation_missing" and rule.name in f.detail for f in mit)
            if rule in unchecked or missing:
                report.advice.append(Advice(kind="mitigate", text=rule.advice))
            if missing and (edit := mitigation_edit(rule, files)) is not None:
                report.edits.append(edit)
        for rule in unchecked:
            report.findings.append(
                Finding(
                    kind="config_not_checked",
                    where="-",
                    detail=f"{rule.name}: upload {' or '.join(rule.files)} to check it",
                )
            )
        if any(f.kind == "mitigation_present" for f in mit):
            report.status = "mitigated"
            report.summary = (
                "An affected version, but the configuration has the CVE's mitigation. "
                "Upgrade anyway: a mitigation narrows the bug, the fix removes it."
            )
            return report

    if affected:
        report.status = "affected"
        names = ", ".join(sorted({f"{c.label} {c.version}" for c in affected}))
        report.summary = f"Affected: {names}."
        if rules and not any(f.kind.startswith("mitigation_") for f in report.findings):
            report.summary += " The configuration was not checked (upload it to see mitigations)."
    elif any(c.version is None for c in relevant) and not any(
        f.kind == "fixed_version" for f in report.findings
    ):
        report.summary = "The relevant components are not pinned to exact versions."
    else:
        pinned = [c for c in relevant if c.version is not None]
        if any(c.version is None for c in relevant):
            report.summary = (
                "Pinned components are outside the affected ranges, some are not pinned."
            )
        else:
            report.status = "not_affected"
            report.summary = (
                "Every relevant component is outside the affected ranges: "
                + ", ".join(f"{c.name} {c.version}" for c in pinned)
            )
    return report


# ---------------------------------------------------------------------------- demo setups


class DemoSetup(BaseModel):
    """PYRE's own sample setup for a CVE (`catalog/demo-setups/<cve>/`): the files a user would
    upload, and a hand-written mitigation to test (`mitigation/<file>`), weak on purpose so the
    stress test has something to find."""

    files: list[SetupFile]
    mitigation: dict[str, str]


def demo_setup(cve_id: str) -> DemoSetup | None:
    root = resources.files("pyre.catalog").joinpath("demo-setups", cve_id.lower())
    if not root.is_dir():
        return None
    files = [
        SetupFile(name=f.name, text=f.read_text(encoding="utf-8"))
        for f in sorted(root.iterdir(), key=lambda f: f.name)
        if f.is_file()
    ]
    mit = root.joinpath("mitigation")
    mitigation = (
        {f.name: f.read_text(encoding="utf-8") for f in mit.iterdir() if f.is_file()}
        if mit.is_dir()
        else {}
    )
    return DemoSetup(files=files, mitigation=mitigation)
