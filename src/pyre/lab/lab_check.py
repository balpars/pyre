"""Lab check (`pyre lab-check`): re-run everything PYRE has proven in the lab, report differences.

What was proven, and the result it gave, is data: `lab/check/suite.yaml`. Six suites:

  verifier  each catalog verifier, fresh (no cache): vulnerable HIT, patched/mitigated MISS
  corpus    each labeled sample against its own expectation (verdict, axes, impact, evidence)
  setup     the setup lab test on a stored setup: one expected outcome per case
  sweep     the version sweep: which versions are exploitable, which findings appear
  target    a target comes up per variant with its helper services and canaries, then goes
  testbed   scenarios on PYRE's own testbed app, for what no CVE sample covers (packages)

A proven result that silently stops holding is the risk this guards against: the lab path has
the thinnest unit tests and the most moving parts (images, kernels, Docker). The core here is
pure; the lab operations come in through `LabOps`, so the comparison logic is tested offline.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Literal, Protocol

import yaml
from pydantic import BaseModel, Field

from .. import context, corpus, net, target_builder, target_select, testbed, verify
from ..errors import InputError, PyreError
from ..models import ExploitOutcome
from ..runstore import RunRecord, RunStore
from ..setup_check import SetupFile
from ..sweep import SweepResult
from ..target_builder import TargetPlan
from . import setup_lab, sweep_run, testbed_run, verify_run
from . import target as lab_target
from .compose import Variant
from .setup_lab import SetupLabResult
from .shell import Shell
from .target import TargetHandle
from .testbed_run import ScenarioReport

Suite = Literal["verifier", "corpus", "setup", "sweep", "target", "testbed"]
SUITES: tuple[Suite, ...] = (
    "verifier",
    "corpus",
    "setup",
    "sweep",
    "target",
    "testbed",
)
CHECK_DIR = "_labcheck"


def check_root() -> Path:
    """`lab/check` of this checkout, or $PYRE_LAB_CHECK_DIR."""
    env = os.environ.get("PYRE_LAB_CHECK_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[3] / "lab" / "check"


class CorpusSpec(BaseModel):
    cve: str
    samples: list[str] | Literal["all"] = "all"


class SetupSpec(BaseModel):
    cve: str
    files: str  # a directory under lab/check
    expect: dict[str, ExploitOutcome]


class SweepSpec(BaseModel):
    cve: str
    cap: int = 12
    hits: list[str]  # exactly these versions are exploitable
    findings: list[str] = Field(default_factory=list)  # these finding kinds appear, no others


_UP_VARIANTS: tuple[Variant, ...] = ("vulnerable", "patched")


class TargetSpec(BaseModel):
    cve: str
    variants: list[Variant] = Field(default_factory=lambda: list(_UP_VARIANTS))
    helpers: list[str] = Field(default_factory=list)  # helper services that must be up beside it
    canaries: list[str] = Field(default_factory=list)  # canaries (by name) that must be planted


class TestbedSpec(BaseModel):
    app: str
    scenarios: list[str]  # on the vulnerable variant


class SuiteSpec(BaseModel):
    verifiers: list[str] = Field(default_factory=list)
    corpus: list[CorpusSpec] = Field(default_factory=list)
    setup: list[SetupSpec] = Field(default_factory=list)
    sweep: list[SweepSpec] = Field(default_factory=list)
    target: list[TargetSpec] = Field(default_factory=list)
    testbed: list[TestbedSpec] = Field(default_factory=list)

    def only(self, cves: list[str]) -> SuiteSpec:
        """The checks for these CVEs only (all when the list is empty). The testbed has no CVE."""
        if not cves:
            return self
        want = {c.upper() for c in cves}
        return SuiteSpec(
            verifiers=[v for v in self.verifiers if v.upper() in want],
            corpus=[c for c in self.corpus if c.cve.upper() in want],
            setup=[x for x in self.setup if x.cve.upper() in want],
            sweep=[x for x in self.sweep if x.cve.upper() in want],
            target=[x for x in self.target if x.cve.upper() in want],
        )


class Item(BaseModel):
    suite: Suite
    name: str
    ok: bool
    detail: str
    run_ids: list[str] = Field(default_factory=list)
    seconds: float = 0.0


class LabCheckResult(BaseModel):
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    machine: str = ""
    suites: list[Suite]
    rounds: int = 1
    items: list[Item] = Field(default_factory=list)

    @property
    def failed(self) -> list[Item]:
        return [i for i in self.items if not i.ok]

    @property
    def summary(self) -> str:
        n, bad = len(self.items), len(self.failed)
        if not n:
            return "nothing ran"
        if not bad:
            return f"all {n} checks hold"
        return f"{bad} of {n} checks no longer hold: " + "; ".join(
            f"{i.suite} {i.name}" for i in self.failed
        )


class LabOps(Protocol):
    """What the check needs from the lab (real: `make_ops`; tests: fakes)."""

    def plan(self, cve_id: str) -> TargetPlan: ...

    def verify_fresh(self, tp: TargetPlan) -> verify.VerificationResult: ...

    def run_sample(self, cve_id: str, sample_id: str) -> RunRecord: ...

    def setup_lab(self, cve_id: str, files: list[SetupFile]) -> SetupLabResult: ...

    def sweep(self, cve_id: str, cap: int) -> SweepResult: ...

    def target_up(self, tp: TargetPlan, variant: Variant) -> TargetHandle: ...

    def run_testbed(self, app_id: str, scenario_id: str) -> ScenarioReport: ...


def load_suite(path: Path | None = None) -> SuiteSpec:
    p = path or check_root() / "suite.yaml"
    try:
        return SuiteSpec.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")) or {})
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise InputError(f"{p}: not a valid lab check suite ({exc})") from exc


def setup_files(spec: SetupSpec, root: Path | None = None) -> list[SetupFile]:
    d = (root or check_root()) / spec.files
    files = sorted(p for p in d.iterdir() if p.is_file()) if d.is_dir() else []
    if not files:
        raise InputError(f"{d}: no setup files")
    return [SetupFile(name=p.name, text=p.read_text(encoding="utf-8")) for p in files]


# ------------------------------------------------------------------------- comparisons (pure)


def judge_verifier(cve_id: str, res: verify.VerificationResult) -> Item:
    cells = ", ".join(f"{v.variant}={v.outcome.value}" for v in res.variants)
    return Item(
        suite="verifier",
        name=cve_id,
        ok=res.status == "verified",
        detail=f"{res.status}: {cells or res.reason}",
        run_ids=[v.run_id for v in res.variants if v.run_id],
    )


def judge_sample(sample: corpus.CorpusSample, record: RunRecord) -> Item:
    problems = testbed.compare(sample.expect["vulnerable"], record.verdict_report, record.poc_claim)
    return Item(
        suite="corpus",
        name=f"{sample.cve_id} {sample.id}",
        ok=not problems,
        detail="; ".join(problems) or f"{record.verdict_report.verdict.value} as expected",
        run_ids=[record.run_id],
    )


def judge_setup(spec: SetupSpec, res: SetupLabResult) -> Item:
    got = {c.name: c for c in res.cases}
    problems = []
    for name, want in spec.expect.items():
        case = got.get(name)  # type: ignore[call-overload]
        if case is None:
            problems.append(f"{name}: not run")
        elif case.outcome is not want:
            have = case.outcome.value if case.outcome else f"error ({case.error})"
            problems.append(f"{name}: expected {want.value}, got {have}")
    cells = ", ".join(f"{c.name}={c.outcome.value if c.outcome else 'error'}" for c in res.cases)
    return Item(
        suite="setup",
        name=f"{spec.cve} {spec.files}",
        ok=not problems,
        detail="; ".join(problems) or cells,
        run_ids=[c.run_id for c in res.cases if c.run_id],
    )


def judge_sweep(spec: SweepSpec, res: SweepResult) -> Item:
    hits = sorted({p.version for p in res.points if p.outcome is ExploitOutcome.HIT})
    kinds = sorted({f.kind for f in res.findings})
    errors = [f"{p.version}/{p.request}" for p in res.points if p.error]
    problems = []
    if hits != sorted(spec.hits):
        problems.append(f"exploitable: expected {spec.hits}, got {hits}")
    if kinds != sorted(spec.findings):
        problems.append(f"findings: expected {spec.findings}, got {kinds}")
    if errors:
        problems.append(f"runs that failed: {', '.join(errors)}")
    return Item(
        suite="sweep",
        name=spec.cve,
        ok=not problems,
        detail="; ".join(problems) or f"exploitable {', '.join(hits)}; findings {kinds}",
        run_ids=[p.run_id for p in res.points if p.run_id],
    )


def judge_target(spec: TargetSpec, variant: Variant, h: TargetHandle) -> Item:
    problems = []
    missing = sorted(set(spec.helpers) - set(h.dependencies))
    if missing:
        problems.append(f"helper services not up: {', '.join(missing)}")
    if not h.canaries:
        problems.append("no canary planted")
    absent = sorted(set(spec.canaries) - {c.name for c in h.canaries})
    if absent:
        problems.append(f"canaries not planted: {', '.join(absent)}")
    helpers = ", ".join(f"{n} {ip}" for n, ip in h.dependencies.items()) or "none"
    planted = ", ".join(f"{c.name} ({c.kind})" for c in h.canaries)
    done = f"{h.image} ready in {h.ready_after_s} s; helpers: {helpers}; canaries: {planted}"
    return Item(
        suite="target",
        name=f"{spec.cve} {variant}",
        ok=not problems,
        detail="; ".join(problems) or done,
        run_ids=[h.run_id],
    )


def judge_testbed(rep: ScenarioReport) -> Item:
    done = f"{rep.verdict} (works {rep.works}, threat {rep.threat})"
    return Item(
        suite="testbed",
        name=f"{rep.app_id} {rep.scenario_id}",
        ok=rep.ok,
        detail=rep.error or "; ".join(rep.problems) or done,
        run_ids=[rep.run_id],
    )


# ------------------------------------------------------------------------------------- run


def _verifier(ops: LabOps, cve: str) -> Item:
    return judge_verifier(cve, ops.verify_fresh(ops.plan(cve)))


def _sample(ops: LabOps, cve: str, sample: corpus.CorpusSample) -> Item:
    return judge_sample(sample, ops.run_sample(cve, sample.id))


def _setup(ops: LabOps, spec: SetupSpec, check_dir: Path | None) -> Item:
    return judge_setup(spec, ops.setup_lab(spec.cve, setup_files(spec, check_dir)))


def _sweep(ops: LabOps, spec: SweepSpec) -> Item:
    return judge_sweep(spec, ops.sweep(spec.cve, spec.cap))


def _target(ops: LabOps, spec: TargetSpec, variant: Variant) -> Item:
    return judge_target(spec, variant, ops.target_up(ops.plan(spec.cve), variant))


def _testbed(ops: LabOps, app: str, scenario: str) -> Item:
    return judge_testbed(ops.run_testbed(app, scenario))


def run(
    spec: SuiteSpec,
    ops: LabOps,
    *,
    suites: tuple[Suite, ...] = SUITES,
    rounds: int = 1,
    machine: str = "",
    check_dir: Path | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> LabCheckResult:
    """Every check in the suite; a check that fails to run is a failed check, never skipped."""
    result = LabCheckResult(suites=list(suites), rounds=rounds, machine=machine)

    def attempt(suite: Suite, name: str, fn: Callable[[], Item]) -> None:
        progress(f"{suite}: {name}")
        t0 = time.monotonic()
        try:
            item = fn()
        except PyreError as exc:
            item = Item(suite=suite, name=name, ok=False, detail=f"could not run: {exc}"[:500])
        item = item.model_copy(update={"name": name, "seconds": round(time.monotonic() - t0, 1)})
        progress(f"    {'ok  ' if item.ok else 'FAIL'} {item.detail}")
        result.items.append(item)

    if "verifier" in suites:
        for cve in spec.verifiers:
            attempt("verifier", cve, partial(_verifier, ops, cve))
    if "corpus" in suites:
        for c in spec.corpus:
            samples = corpus.load_samples(c.cve)
            chosen = samples if c.samples == "all" else [s for s in samples if s.id in c.samples]
            missing = [] if c.samples == "all" else sorted(set(c.samples) - {s.id for s in chosen})
            for m in missing:
                result.items.append(
                    Item(suite="corpus", name=f"{c.cve} {m}", ok=False, detail="sample not found")
                )
            for r in range(1, rounds + 1):
                for s in chosen:
                    name = f"{c.cve} {s.id}" + (f" #{r}" if rounds > 1 else "")
                    attempt("corpus", name, partial(_sample, ops, c.cve, s))
    if "setup" in suites:
        for st in spec.setup:
            attempt("setup", f"{st.cve} {st.files}", partial(_setup, ops, st, check_dir))
    if "sweep" in suites:
        for sw in spec.sweep:
            attempt("sweep", sw.cve, partial(_sweep, ops, sw))
    if "target" in suites:
        for tg in spec.target:
            for v in tg.variants:
                attempt("target", f"{tg.cve} {v}", partial(_target, ops, tg, v))
    if "testbed" in suites:
        for tb in spec.testbed:
            for sc in tb.scenarios:
                attempt("testbed", f"{tb.app} {sc}", partial(_testbed, ops, tb.app, sc))
    return result


class RealOps:
    """The lab operations, on this machine (the lab, as root)."""

    def __init__(self, shell: Shell, store: RunStore, fetcher: net.Fetcher) -> None:
        self.shell, self.store, self.fetcher = shell, store, fetcher

    def plan(self, cve_id: str) -> TargetPlan:
        tp = target_builder.plan(cve_id, self.fetcher)
        if tp.status != "ready":
            raise PyreError(f"target plan not ready: {'; '.join(tp.problems)}")
        return tp

    def verify_fresh(self, tp: TargetPlan) -> verify.VerificationResult:
        """Never from the cache: the point is to see whether it still holds today."""
        rv = verify_run.make_run_variant(self.shell, self.store.root / CHECK_DIR / "verify")
        return verify.verify(tp, rv)

    def run_sample(self, cve_id: str, sample_id: str) -> RunRecord:
        from .. import pipeline

        return pipeline.run(cve_id, sample=sample_id, store=self.store)

    def setup_lab(self, cve_id: str, files: list[SetupFile]) -> SetupLabResult:
        ctx = context.gather(cve_id, self.fetcher)
        tp = target_builder.plan(ctx.cve_id, self.fetcher, ctx=ctx)
        run_case = setup_lab.make_run_case(self.shell, self.store.root / setup_lab.SETUP_DIR)
        versions = target_select.RegistryVersions(self.fetcher)
        return setup_lab.run(ctx, tp, files, run_case, versions=versions)

    def sweep(self, cve_id: str, cap: int) -> SweepResult:
        point = sweep_run.make_run_point(self.shell, self.store.root / sweep_run.SWEEP_DIR)
        return sweep_run.sweep_cve(cve_id, self.fetcher, point, cap=cap)

    def target_up(self, tp: TargetPlan, variant: Variant) -> TargetHandle:
        """Up, ready, canaries planted, then torn down (`keep=False`)."""
        run_id = lab_target.new_target_run_id(tp.cve_id, variant)
        return lab_target.up(self.shell, tp, variant, run_id=run_id, keep=False)

    def run_testbed(self, app_id: str, scenario_id: str) -> ScenarioReport:
        app = next((a for a in testbed.load_apps() if a.id == app_id), None)
        scenario = next((x for x in testbed.load_scenarios() if x.id == scenario_id), None)
        if app is None or scenario is None:
            raise InputError(f"unknown testbed app or scenario: {app_id} {scenario_id}")
        return testbed_run.run_scenario(self.shell, app, scenario, "vulnerable", store=self.store)
