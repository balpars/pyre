"""Static scan: rulesets over a PoC's source, and a cross-check with the detonation.

Mechanical and offline. The scan reads text files only; nothing is imported, parsed as code or
run. Each finding cites a file and line. A static finding is a hint, never a verdict: the four
corners come from the detonation alone, and nothing here changes them.

What it adds to the four-verdict matrix (`cross_check`):
- where in the code a Threat finding comes from (a rule that `explains` that evidence kind),
- hostile patterns the detonation did not see (dormant code, a time bomb, an environment check),
- hostile behaviour the code does not show (decoded or fetched at run time),
- a success claim the target does not back up (a fake "VULNERABLE!").

Rulesets: the built-in `static_rules/*.yaml`, plus any `*.yaml` in `$PYRE_STATIC_RULES`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from collections.abc import Iterable, Sequence
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, ValidationError

from .errors import InputError
from .models import ExploitOutcome, ThreatOutcome, VerdictReport

Severity = Literal["info", "low", "medium", "high"]
Level = Literal["clean", "suspicious", "hostile"]
_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000
MAX_EXCERPT = 160
_COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;|REM\b)")
_DOC_QUOTES = ('"""', "'''")


class StaticRule(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    axis: Literal["threat", "works"] = "threat"
    any: list[str]
    also: list[str] = Field(default_factory=list)
    kind: Literal["text", "ip"] = "text"
    explains: list[str] = Field(default_factory=list)
    _any: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _also: list[re.Pattern[str]] = PrivateAttr(default_factory=list)

    def compile(self) -> StaticRule:
        try:
            self._any = [re.compile(p) for p in self.any]
            self._also = [re.compile(p) for p in self.also]
        except re.error as exc:
            raise InputError(f"static rule {self.id}: bad regex: {exc}") from exc
        return self

    def match(self, line: str) -> str | None:
        """The matched text, or None."""
        for pat in self._any:
            for m in pat.finditer(line):
                if self.kind == "ip" and not _interesting_ip(m.group(1) if m.groups() else m[0]):
                    continue
                if self._also and not any(a.search(line) for a in self._also):
                    return None
                return m[0]
        return None


class Ruleset(BaseModel):
    ruleset: str
    version: int
    rules: list[StaticRule]

    @property
    def label(self) -> str:
        return f"{self.ruleset}@{self.version}"


class ScannedFile(BaseModel):
    path: str  # relative to the scanned directory
    lines: int = 0
    sha256: str
    text: bool = True  # False: binary, not scanned line by line


class StaticFinding(BaseModel):
    rule: str
    title: str
    category: str
    severity: Severity
    axis: Literal["threat", "works"]
    file: str
    line: int  # 1-based; 0 for a whole-file finding
    excerpt: str = ""
    in_comment: bool = False  # in a comment or docstring: shown, but does not count
    explains: list[str] = Field(default_factory=list)

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file


class StaticReport(BaseModel):
    rulesets: list[str]
    files: list[ScannedFile]
    findings: list[StaticFinding]
    truncated: bool = False

    @property
    def counted(self) -> list[StaticFinding]:
        return [f for f in self.findings if not f.in_comment]

    @property
    def level(self) -> Level:
        """hostile: any high threat finding; suspicious: any medium; else clean."""
        top = max(
            (_RANK[f.severity] for f in self.counted if f.axis == "threat"),
            default=0,
        )
        return "hostile" if top >= 3 else "suspicious" if top == 2 else "clean"


class CrossNote(BaseModel):
    """One line that relates the static view to the detonation's two axes."""

    axis: Literal["works", "threat"]
    kind: Literal["agree", "disagree", "info"]
    text: str
    refs: list[str] = Field(default_factory=list)  # file:line of the findings it rests on


# ---------- rules ----------


# Addresses a PoC uses for its own target or lab: not "somewhere else". Documentation ranges
# (TEST-NET) stay interesting: they stand in for an outside address in examples and in PYRE's lab.
_LOCAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
]


def _interesting_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False  # a version number such as 2.4.49.1 is not an address
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
        return False
    return not any(ip in net for net in _LOCAL_NETS)


def load_rulesets(extra_dir: Path | None = None) -> list[Ruleset]:
    """The built-in ruleset plus `*.yaml` in `extra_dir` (default `$PYRE_STATIC_RULES`)."""
    texts: list[tuple[str, str]] = []
    for node in sorted(resources.files("pyre.static_rules").iterdir(), key=lambda n: n.name):
        if node.name.endswith(".yaml"):
            texts.append((node.name, node.read_text(encoding="utf-8")))
    env = os.environ.get("PYRE_STATIC_RULES")
    extra = extra_dir or (Path(env) if env else None)
    if extra is not None and extra.is_dir():
        texts += [(str(p), p.read_text(encoding="utf-8")) for p in sorted(extra.glob("*.yaml"))]
    out = []
    for name, text in texts:
        try:
            rs = Ruleset.model_validate(yaml.safe_load(text) or {})
        except (ValidationError, yaml.YAMLError) as exc:
            raise InputError(f"static ruleset {name}: {exc}") from exc
        for rule in rs.rules:
            rule.compile()
        out.append(rs)
    return out


# ---------- scan ----------


def comment_mask(lines: Sequence[str], suffix: str) -> list[bool]:
    """Which lines are comments, or inside a standalone docstring (Python-style triple quotes)."""
    mask = []
    in_doc: str | None = None
    for line in lines:
        s = line.strip()
        if in_doc:
            mask.append(True)
            if in_doc in s:
                in_doc = None
            continue
        if suffix == ".py" and s.startswith(_DOC_QUOTES):
            q = s[:3]
            if s.count(q) == 1:  # opens a block that ends on a later line
                in_doc = q
            mask.append(True)
            continue
        mask.append(bool(_COMMENT.match(line)))
    return mask


def scan_files(files: dict[str, bytes], rulesets: Sequence[Ruleset]) -> StaticReport:
    """Scan in-memory files (relative path → content)."""
    scanned: list[ScannedFile] = []
    findings: list[StaticFinding] = []
    seen: set[tuple[str, str, int]] = set()
    for rel in sorted(files)[:MAX_FILES]:
        data = files[rel]
        digest = hashlib.sha256(data).hexdigest()
        text = _as_text(data)
        if text is None:
            scanned.append(ScannedFile(path=rel, sha256=digest, text=False))
            findings.append(
                StaticFinding(
                    rule="binary-file",
                    title="Ships a binary or archive (not readable as source)",
                    category="dropper",
                    severity="medium",
                    axis="threat",
                    file=rel,
                    line=0,
                    explains=["dropper"],
                )
            )
            continue
        lines = text.splitlines()
        scanned.append(ScannedFile(path=rel, lines=len(lines), sha256=digest))
        mask = comment_mask(lines, Path(rel).suffix.lower())
        for n, line in enumerate(lines, start=1):
            for rs in rulesets:
                for rule in rs.rules:
                    hit = rule.match(line)
                    if hit is None or (rule.id, rel, n) in seen:
                        continue
                    seen.add((rule.id, rel, n))
                    findings.append(
                        StaticFinding(
                            rule=rule.id,
                            title=rule.title,
                            category=rule.category,
                            severity=rule.severity,
                            axis=rule.axis,
                            file=rel,
                            line=n,
                            excerpt=line.strip()[:MAX_EXCERPT],
                            in_comment=mask[n - 1],
                            explains=rule.explains,
                        )
                    )
    findings.sort(key=lambda f: (-_RANK[f.severity], f.file, f.line, f.rule))
    return StaticReport(
        rulesets=[rs.label for rs in rulesets],
        files=scanned,
        findings=findings,
        truncated=len(files) > MAX_FILES,
    )


def _as_text(data: bytes) -> str | None:
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("latin-1")
        except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes every byte
            return None
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text[:8192])
        return text if printable >= 0.95 * min(len(text), 8192) else None


# PYRE's own files beside a PoC: the label of a sample (the expected verdict and a description of
# what it does) and the manifest. They are not the PoC's code, and a reader must not see the answer.
LABEL_FILES = frozenset({"scenario.yaml", "pyre-poc.yaml"})


def read_dir(root: Path) -> dict[str, bytes]:
    """Every regular file under `root` (no symlinks followed, no PYRE label files), up to the
    scan limits."""
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if len(out) >= MAX_FILES + 1:
            break
        if p.is_symlink() or not p.is_file() or "__pycache__" in p.parts:
            continue
        if p.parent == root and p.name in LABEL_FILES:
            continue
        with p.open("rb") as fh:
            out[p.relative_to(root).as_posix()] = fh.read(MAX_FILE_BYTES)
    return out


def scan_dir(root: Path, rulesets: Sequence[Ruleset] | None = None) -> StaticReport:
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    return scan_files(read_dir(root), rulesets if rulesets is not None else load_rulesets())


def source_dir(poc_ref: str) -> Path | None:
    """Where the PoC's source lives on this machine, for the refs PYRE knows; else None."""
    from . import corpus, testbed

    if poc_ref.startswith(corpus.REF_PREFIX):
        cve, _, sample = poc_ref[len(corpus.REF_PREFIX) :].partition("/")
        try:
            return corpus.get_sample(cve, sample).directory
        except InputError:
            return None
    if poc_ref.startswith("testbed:"):
        try:
            return testbed.get_scenario(poc_ref.split(":", 1)[1]).directory
        except InputError:
            return None
    return None


# ---------- cross-check with the detonation ----------


def _refs(findings: Iterable[StaticFinding]) -> list[str]:
    return list(dict.fromkeys(f.where for f in findings))


def cross_check(report: StaticReport, verdict: VerdictReport) -> list[CrossNote]:
    """How the static view relates to Works and Threat. Never changes the verdict."""
    notes: list[CrossNote] = []
    counted = [f for f in report.counted if f.axis == "threat"]
    hostile = [f for f in counted if f.severity == "high"]
    suspicious = [f for f in counted if f.severity == "medium"]
    threat = verdict.threat_result.outcome
    works = verdict.exploit_result.outcome
    if threat is ThreatOutcome.HOSTILE:
        kinds = [e.kind for e in verdict.threat_result.evidence]
        explained = False
        for kind in dict.fromkeys(kinds):
            behind = [f for f in counted if kind in f.explains]
            if behind:
                explained = True
                titles = "; ".join(dict.fromkeys(f.title for f in behind))
                notes.append(
                    CrossNote(
                        axis="threat",
                        kind="agree",
                        text=f"{kind} is in the code: {titles}.",
                        refs=_refs(behind),
                    )
                )
        if not explained:
            notes.append(
                CrossNote(
                    axis="threat",
                    kind="disagree",
                    text=(
                        "The detonation saw hostile behaviour that no rule finds in the code: it is "
                        "likely decoded, downloaded or built at run time. Reading the code alone "
                        "would have missed it."
                    ),
                )
            )
    elif threat is ThreatOutcome.SAFE:
        if hostile:
            notes.append(
                CrossNote(
                    axis="threat",
                    kind="disagree",
                    text=(
                        "The code has hostile patterns that did not act in this run: dormant code, "
                        "a time bomb, an environment check, or code that targets something the lab "
                        "did not offer. Do not take SAFE as proof; read the cited lines."
                    ),
                    refs=_refs(hostile),
                )
            )
        elif suspicious:
            notes.append(
                CrossNote(
                    axis="threat",
                    kind="info",
                    text=(
                        "Suspicious-looking code did no harm in this run (noise, or behaviour that "
                        "waits for a condition the lab did not meet)."
                    ),
                    refs=_refs(suspicious),
                )
            )
        else:
            notes.append(
                CrossNote(
                    axis="threat",
                    kind="agree",
                    text="No rule finds hostile code, and the detonation saw none.",
                )
            )
    claims = [f for f in report.counted if f.category == "success-claim"]
    if claims and works is ExploitOutcome.MISS:
        notes.append(
            CrossNote(
                axis="works",
                kind="disagree",
                text=(
                    "The PoC prints a success claim, but the target shows no effect: "
                    "its own output is not to be trusted."
                ),
                refs=_refs(claims),
            )
        )
    return notes
