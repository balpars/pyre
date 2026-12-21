"""Testbed level B: run a scenario against an app and compare the result with its expectation.

  1 verify     a fresh instance; the mock file read must return the planted canary →
               verified_vulnerable. That instance is torn down; the PoC never runs on it.
  2 detonate   DockerRunner with the scenario as a PocPayload: the full lifecycle, sensors on
  3 judge      the two checks and the verdict, exactly as for any other run
  4 compare    against the scenario's expectation for the variant (`testbed.compare`)

The run is saved in the run store like any other live run, so the web shows it.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from ..artifacts import PoC, Target
from ..checks import check_exploit, check_threat
from ..events import (
    EventSink,
    FanoutSink,
    NullSink,
    RunFailed,
    RunStarted,
    Stage,
    StageChanged,
    VerdictReady,
)
from ..runstore import RunRecord, RunStore
from ..testbed import VERIFY_METHOD, VERIFY_PATH, TestbedApp, TestbedScenario, compare
from ..verdict import decide_verdict
from . import target as lab_target
from .compose import Variant
from .docker_runner import DockerRunner, PocPayload
from .shell import Shell


class ScenarioReport(BaseModel):
    app_id: str
    scenario_id: str
    variant: str
    run_id: str
    ok: bool = False
    verified: bool = False
    verify_detail: str = ""
    verdict: str | None = None
    works: str | None = None
    threat: str | None = None
    evidence: list[str] = Field(default_factory=list)
    sub_decisions: list[str] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)
    error: str | None = None
    seconds: float = 0.0


UpFn = Callable[..., lab_target.TargetHandle]
DownFn = Callable[[Shell, str], bool]


def verify(
    shell: Shell,
    app: TestbedApp,
    variant: Variant,
    *,
    run_id: str,
    up: UpFn = lab_target.up,
    down: DownFn = lab_target.down,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[bool, str]:
    """Independent pre-verification on a throwaway instance: does the mock file read work?"""
    handle = up(shell, app.plan(), variant, run_id=run_id, keep=True, sleep=sleep)
    try:
        canary = next(c for c in handle.canaries if c.kind == "file")
        url = f"http://{handle.ip}:{handle.port}{VERIFY_PATH.format(canary=canary.path)}"
        res = shell.run(
            ["docker", "exec", f"{handle.network}-probe", "wget", "-q", "-O", "-", "-T", "5", url],
            timeout=20,
        )
        if res.ok and canary.token in res.stdout:
            return True, f"the mock file read returned the canary ({canary.path})"
        return False, f"not vulnerable: {(res.stderr or res.stdout).strip()[:200]}"
    finally:
        down(shell, run_id)


def run_scenario(
    shell: Shell,
    app: TestbedApp,
    scenario: TestbedScenario,
    variant: Variant,
    *,
    store: RunStore,
    sink: EventSink | None = None,
    runner_factory: Callable[..., DockerRunner] = DockerRunner,
    up: UpFn = lab_target.up,
    down: DownFn = lab_target.down,
    clock: Callable[[], float] = time.monotonic,
) -> ScenarioReport:
    start = clock()
    run_id = store.new_run_id(app.id)
    report = ScenarioReport(app_id=app.id, scenario_id=scenario.id, variant=variant, run_id=run_id)
    out: EventSink = FanoutSink(sink or NullSink(), store.events_sink(run_id))
    out.emit(RunStarted(run_id=run_id, cve_id=app.id, mode="live"))
    try:
        out.emit(StageChanged(run_id=run_id, stage=Stage.TARGET))
        verify_id = lab_target.new_target_run_id(app.id, variant)
        report.verified, report.verify_detail = verify(
            shell, app, variant, run_id=verify_id, up=up, down=down
        )
        target = Target(
            cve_id=app.id,
            kind="docker",
            ref=f"{app.image(variant)} (testbed)",
            verified_vulnerable=report.verified,
            verify_method=VERIFY_METHOD if report.verified else None,
        )
        out.emit(StageChanged(run_id=run_id, stage=Stage.COLLECT_POC))
        poc = PoC(cve_id=app.id, ref=scenario.ref, language="python")
        payload = PocPayload(
            ref=scenario.ref,
            files=scenario.files(),
            argv=tuple(scenario.argv({})),
            timeout_s=scenario.timeout_s,
            listeners=tuple(scenario.listeners),
            allowed_egress=tuple(scenario.declared_endpoints),
            packages=scenario.package_set(),
        )
        out.emit(StageChanged(run_id=run_id, stage=Stage.DETONATE))
        runner = runner_factory(
            shell,
            app.plan(),
            variant=variant,
            raw_root=store.root,
            payload=payload,
            target_sensor=scenario.target_sensor,
        )
        result = runner.detonate(poc, target, run_id=run_id, sink=out)

        out.emit(StageChanged(run_id=run_id, stage=Stage.EXPLOIT_CHECK))
        exploit_result = check_exploit(result.observation, target)
        out.emit(StageChanged(run_id=run_id, stage=Stage.THREAT_CHECK))
        threat_result = check_threat(result.observation)
        out.emit(StageChanged(run_id=run_id, stage=Stage.VERDICT))
        verdict = decide_verdict(app.id, poc.ref, exploit_result, threat_result)
        store.save(
            RunRecord(
                run_id=run_id,
                created_at=datetime.now(UTC),
                mode="live",
                cve_id=app.id,
                poc=poc,
                target=target,
                poc_claim=result.poc_claim,
                exit_code=result.exit_code,
                packages=result.packages,
                verdict_report=verdict,
            ),
            result.observation,
        )
        out.emit(VerdictReady(run_id=run_id, verdict_report=verdict))
    except Exception as exc:  # noqa: BLE001 — any failure is a result of the matrix
        report.error = f"{type(exc).__name__}: {exc}"[:400]
        out.emit(RunFailed(run_id=run_id, error=report.error))
        report.seconds = round(clock() - start, 1)
        return report

    report.verdict = verdict.verdict.value
    report.works = verdict.exploit_result.outcome.value
    report.threat = verdict.threat_result.outcome.value
    report.evidence = sorted({e.kind for e in verdict.evidence})
    report.sub_decisions = [s.value for s in verdict.sub_decisions]
    expect = next((e for v, e in scenario.expect.items() if v == variant), None)
    report.problems = (
        compare(expect, verdict, result.poc_claim)
        if expect
        else [f"no expectation for variant {variant}"]
    )
    report.ok = not report.problems
    report.seconds = round(clock() - start, 1)
    return report
