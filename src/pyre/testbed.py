"""Testbed apps and scenarios: our own targets and PoCs for testing the lab itself.

Each app lives in `lab/testbed/apps/<name>/`: a Dockerfile, its source and `testbed.yaml`.
The apps differ in base distribution, language stack and package manager, so the infra
can be shown to bring up "any project", not only Vulhub images. They go through the same
path as CVE targets (compose rewrite, lab network, readiness, canaries, teardown); the only
difference is that the variant is the PYRE_VARIANT build argument instead of another image.

Scenarios live in `lab/testbed/scenarios/<name>/`: a small PoC (stdlib Python, run in the
researcher box) and `scenario.yaml` with what must come out of a run per variant — verdict,
axes, evidence kinds that must and must not appear, sub-decisions. Every app offers the same
mock vulnerability API (`/vuln/*`, vulnerable variant only), so every scenario runs against
every app.

An app may bring helper services (`helpers`, compose service definitions: a store, a database)
that the app talks to by name; they go through the same multi-service path as a CVE target with
a database, and never get the variant build argument.

Nothing here touches Docker; it only reads files, builds plans and compares results.
"""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import Any, Literal, Protocol

import yaml
from pydantic import BaseModel, Field, PrivateAttr

from . import target_select
from .catalog import vulhub
from .errors import InputError
from .models import ExploitOutcome, SubDecision, ThreatOutcome, Verdict, VerdictReport
from .packages import PackageSet, pack_source
from .target_builder import CatalogEntry, TargetPlan

APP_SERVICE = "app"
IMAGE_REPO = "pyre-testbed"
_MAX_FILE_BYTES = 256 * 1024
_MAX_FILES = 64

# Testbed pre-verification: on a fresh instance, the mock file-read endpoint must return the
# planted canary. True only for the vulnerable variant; that instance is then discarded.
VERIFY_METHOD = "testbed-read"
VERIFY_PATH = "/vuln/read?path={canary}"
PLACEHOLDERS = ("{TARGET_URL}", "{TARGET_HOST}", "{TARGET_PORT}", "{LHOST}", "{LPORT}")

TestbedVariant = Literal["vulnerable", "patched"]
_ALL_VARIANTS: tuple[TestbedVariant, ...] = ("vulnerable", "patched")


def testbed_root() -> Path:
    """`lab/testbed` of this checkout (the lab VM uses an editable install), or $PYRE_TESTBED_DIR."""
    env = os.environ.get("PYRE_TESTBED_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "lab" / "testbed"


class SmokeRequest(BaseModel):
    """A harmless request sent after bring-up; `{variant}` in `contains` is substituted."""

    path: str = "/"
    status: list[int] = Field(default_factory=lambda: [200])
    contains: str = ""


class TestbedApp(BaseModel):
    id: str = Field(pattern=r"^tb-[a-z0-9]+(-[a-z0-9]+)*$")
    title: str
    base: str  # base image of the final stage, e.g. debian:bookworm-slim
    stack: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    variants: list[TestbedVariant] = Field(default_factory=lambda: list(_ALL_VARIANTS))
    target: CatalogEntry
    smoke: list[SmokeRequest] = Field(default_factory=list)
    helpers: dict[str, dict[str, Any]] = Field(default_factory=dict)  # service name -> compose
    _dir: Path = PrivateAttr()

    @property
    def name(self) -> str:
        return self.id.removeprefix("tb-")

    @property
    def directory(self) -> Path:
        return self._dir

    def image(self, variant: str) -> str:
        return f"{IMAGE_REPO}/{self.name}:{variant}"

    def plan(self) -> TargetPlan:
        """A ready TargetPlan whose build context is this app's directory."""
        app: dict[str, Any] = {
            "build": {"context": ".", "args": {"PYRE_VARIANT": "vulnerable"}},
            "image": self.image("vulnerable"),
        }
        if self.helpers:
            app["depends_on"] = list(self.helpers)
        compose = {"services": {APP_SERVICE: app, **copy.deepcopy(self.helpers)}}
        env = vulhub.VulhubEnv(
            path=f"testbed/{self.name}",
            commit="local",
            files=_read_context(self._dir),
            compose=compose,
            base_images=[self.base],
        )
        choice = target_select.TargetChoice(
            cve_id=self.id,
            product=f"testbed:{self.name}",
            product_kind="service",
            status="ok",
        )
        entry = self.target.model_copy(update={"service": APP_SERVICE})
        return TargetPlan(
            cve_id=self.id,
            status="ready",
            choice=choice,
            entry=entry,
            env=env,
            variants={v: self.image(v) for v in self.variants},
            config_source=f"testbed:{self.name}",
            variant_by="build_arg",
        )


def load_apps(root: Path | None = None) -> list[TestbedApp]:
    apps_dir = (root or testbed_root()) / "apps"
    if not apps_dir.is_dir():  # an installed package without the source checkout
        return []
    return [_load(d) for d in sorted(apps_dir.iterdir()) if (d / "testbed.yaml").is_file()]


def get_app(app_id: str, root: Path | None = None) -> TestbedApp:
    for app in load_apps(root):
        if app.id == app_id:
            return app
    known = ", ".join(a.id for a in load_apps(root)) or "none"
    raise InputError(f"unknown testbed app: {app_id!r} (known: {known})")


def _load(d: Path) -> TestbedApp:
    data = yaml.safe_load((d / "testbed.yaml").read_text(encoding="utf-8")) or {}
    app = TestbedApp.model_validate(data)
    if app.name != d.name:
        raise InputError(f"{d}: id {app.id!r} must be 'tb-' + the directory name")
    for name, svc in app.helpers.items():
        build = (svc or {}).get("build")
        ctx = build if isinstance(build, str) else (build or {}).get("context", ".")
        if name == APP_SERVICE or not (d / str(ctx)).resolve().is_relative_to(d.resolve()):
            raise InputError(f"{d}: helper {name!r} must be named apart from the app and build "
                             "inside the app's directory")  # fmt: skip
    if not (d / "Dockerfile").is_file():
        raise InputError(f"{d}: no Dockerfile")
    app._dir = d
    return app


def _read_context(d: Path) -> dict[str, str]:
    """The build context as text files (testbed.yaml excluded). Small, text-only, no symlinks."""
    files: dict[str, str] = {}
    for p in sorted(d.rglob("*")):
        if p.is_symlink():
            raise InputError(f"{p}: symlinks are not allowed in a testbed app")
        if not p.is_file() or p.name == "testbed.yaml" or "__pycache__" in p.parts:
            continue
        if p.stat().st_size > _MAX_FILE_BYTES:
            raise InputError(f"{p}: larger than {_MAX_FILE_BYTES} bytes")
        try:
            # Bytes as they are (no newline translation): a sample may check a file's hash.
            files[p.relative_to(d).as_posix()] = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"{p}: only text files are allowed") from exc
    if len(files) > _MAX_FILES:
        raise InputError(f"{d}: more than {_MAX_FILES} files")
    return files


# --------------------------------------------------------------------------- scenarios


class Expectation(BaseModel):
    """What a run of the scenario must produce on one variant."""

    verdict: Verdict
    works: ExploitOutcome
    threat: ThreatOutcome
    impact: str | None = None
    evidence: list[str] = Field(default_factory=list)  # kinds that must appear
    absent: list[str] = Field(default_factory=list)  # kinds that must not appear
    sub_decisions: list[SubDecision] = Field(default_factory=list)  # exact list
    # The harness may read OUR OWN PoC's output (e.g. "HELD"/"BREACH" in boundary tests).
    # This never reaches the verdict: the checks still never see the PoC's claim.
    claim_contains: list[str] = Field(default_factory=list)
    claim_absent: list[str] = Field(default_factory=list)


class TestbedScenario(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    title: str
    description: str = ""
    entrypoint: str = "poc.py"
    args: list[str] = Field(default_factory=lambda: ["{TARGET_URL}"])
    timeout_s: int = Field(default=60, ge=1, le=600)
    listeners: list[int] = Field(default_factory=list)
    # Stands in for the user's input when starting a run (Observation.allowed_egress).
    declared_endpoints: list[str] = Field(default_factory=list)
    # Apps this scenario cannot apply to, with the reason (shown, never silently dropped).
    not_for: dict[str, str] = Field(default_factory=dict)
    # Only these apps (empty: all). For tests that do not depend on the target app.
    apps: list[str] = Field(default_factory=list)
    # "active" switches the passive target sensor proof off, so the runner's fallback (a marked
    # process run in the target) has to carry the check. For scenarios that test the fallback.
    target_sensor: Literal["passive", "active"] = "passive"
    # PYRE's own packages (`lab/testbed/packages/<name>/`), installed before the PoC runs.
    packages: list[str] = Field(default_factory=list)
    expect: dict[TestbedVariant, Expectation]
    _dir: Path = PrivateAttr()

    @property
    def ref(self) -> str:
        return f"testbed:{self.id}"

    @property
    def directory(self) -> Path:
        return self._dir

    def package_set(self) -> PackageSet | None:
        if not self.packages:
            return None
        root = self._dir.parent.parent / "packages"
        for name in self.packages:
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or not (root / name).is_dir():
                raise InputError(f"{self._dir}: no testbed package {name!r}")
        files = [
            pack_source(n.replace("-", "_"), "1.0", _read_context(root / n)) for n in self.packages
        ]
        return PackageSet(requirements=tuple(self.packages), files=tuple(files))

    def files(self) -> dict[str, str]:
        return {k: v for k, v in _read_context(self._dir).items() if k != "scenario.yaml"}

    def argv(self, values: dict[str, str]) -> list[str]:
        """The command run in the researcher box, placeholders filled in (`.js` runs with node)."""
        out = ["node" if self.entrypoint.endswith(".js") else "python3", self.entrypoint]
        for a in self.args:
            for key in PLACEHOLDERS:
                a = a.replace(key, values.get(key, key))
            out.append(a)
        return out


def load_scenarios(root: Path | None = None) -> list[TestbedScenario]:
    d = (root or testbed_root()) / "scenarios"
    if not d.is_dir():
        return []
    return [_load_scenario(x) for x in sorted(d.iterdir()) if (x / "scenario.yaml").is_file()]


def get_scenario(scenario_id: str, root: Path | None = None) -> TestbedScenario:
    for sc in load_scenarios(root):
        if sc.id == scenario_id:
            return sc
    known = ", ".join(s.id for s in load_scenarios(root)) or "none"
    raise InputError(f"unknown testbed scenario: {scenario_id!r} (known: {known})")


def _load_scenario(d: Path) -> TestbedScenario:
    data = yaml.safe_load((d / "scenario.yaml").read_text(encoding="utf-8")) or {}
    sc = TestbedScenario.model_validate(data)
    if sc.id != d.name:
        raise InputError(f"{d}: id {sc.id!r} must equal the directory name")
    if not (d / sc.entrypoint).is_file():
        raise InputError(f"{d}: entrypoint {sc.entrypoint!r} not found")
    sc._dir = d
    return sc


def skip_reason(scenario: TestbedScenario, app_id: str, variant: str) -> str | None:
    """Why this app × variant is not run for the scenario, or None if it is."""
    if scenario.apps and app_id not in scenario.apps:
        return f"only for {', '.join(scenario.apps)}"
    if app_id in scenario.not_for:
        return scenario.not_for[app_id]
    if variant not in scenario.expect:
        return f"no expectation for the {variant} variant"
    return None


def compare(expect: Expectation, report: VerdictReport, claim: str | None = None) -> list[str]:
    """Differences between the expectation and the verdict; empty when the run matches."""
    problems: list[str] = []
    for text in expect.claim_contains:
        if text not in (claim or ""):
            problems.append(f"PoC output lacks {text!r}")
    for text in expect.claim_absent:
        if text in (claim or ""):
            problems.append(f"PoC output contains {text!r}")
    axes: list[tuple[str, Enum, Enum]] = [
        ("verdict", expect.verdict, report.verdict),
        ("works", expect.works, report.exploit_result.outcome),
        ("threat", expect.threat, report.threat_result.outcome),
    ]
    for key, want, value in axes:
        if value is not want:
            problems.append(f"{key}: expected {want.value}, got {value.value}")
    if expect.impact is not None and report.exploit_result.impact != expect.impact:
        problems.append(f"impact: expected {expect.impact}, got {report.exploit_result.impact}")
    kinds = {e.kind for e in report.evidence}
    for k in expect.evidence:
        if k not in kinds:
            problems.append(f"missing evidence: {k}")
    for k in expect.absent:
        if k in kinds:
            problems.append(f"unexpected evidence: {k}")
    if report.sub_decisions != expect.sub_decisions:
        problems.append(
            f"sub_decisions: expected {[s.value for s in expect.sub_decisions]}, "
            f"got {[s.value for s in report.sub_decisions]}"
        )
    return problems


class CornerAccuracy(BaseModel):
    """How the runs that should land in one corner were judged."""

    corner: Verdict
    total: int = 0
    correct: int = 0
    wrong: dict[str, int] = Field(default_factory=dict)  # judged as → count ("error": no verdict)

    @property
    def ratio(self) -> float:
        return self.correct / self.total if self.total else 0.0


class _JudgedRun(Protocol):
    scenario_id: str
    variant: str
    verdict: str | None


def corner_accuracy(
    runs: Iterable[_JudgedRun], scenarios: Iterable[TestbedScenario]
) -> list[CornerAccuracy]:
    """Per expected corner: how many runs landed in it. The testbed's expectations are the
    ground truth here; only the corner is compared, not the evidence (that is `compare`)."""
    expected = {s.id: s.expect for s in scenarios}
    rows = {v: CornerAccuracy(corner=v) for v in Verdict}
    for run in runs:
        exp = expected.get(run.scenario_id, {}).get(run.variant)  # type: ignore[call-overload]
        if exp is None:
            continue
        row = rows[exp.verdict]
        row.total += 1
        if run.verdict == exp.verdict.value:
            row.correct += 1
        else:
            got = run.verdict or "error"
            row.wrong[got] = row.wrong.get(got, 0) + 1
    return [r for r in rows.values() if r.total]
