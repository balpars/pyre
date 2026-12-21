"""End-to-end orchestration: PoC → verified target → single detonation →
two checks → four-corner verdict.

The triage end of 'one engine, two ends'. The core does not write to the console: each
stage is reported to an EventSink (the CLI renders, the run store saves, later the web
listens).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from . import detonation, poc_collector, target_builder
from .artifacts import DetonationResult, PoC, Target
from .checks import check_exploit, check_threat
from .endpoints import normalize_endpoints
from .errors import PyreError
from .events import (
    EventSink,
    FanoutSink,
    NotesOnly,
    NullSink,
    RunFailed,
    RunStarted,
    Stage,
    StageChanged,
    VerdictReady,
)
from .runstore import RunRecord, RunStore, new_run_id
from .timeline import Regression
from .user_poc import UserPoc
from .verdict import decide_verdict, verdict_from_observation


def run(
    cve_id: str,
    *,
    mock: bool = False,
    sink: EventSink | None = None,
    store: RunStore | None = None,
    null_poc: bool = False,
    sample: str | None = None,
    user_poc: UserPoc | None = None,
    allowed_egress: Sequence[str] = (),
) -> RunRecord:
    """A single run. If `store` is given, the run is saved under `runs/<id>/`.

    Live mode runs in the lab: `null_poc=True` (a harmless command instead of the PoC),
    `sample=<id>`, a labeled PoC from PYRE's own corpus (`corpus/<cve>/<id>/`), or `user_poc`, the
    files and command line the user handed over (saved with the run under `poc/`). The target is
    verified first when the catalog defines a verifier. PoCs PYRE would fetch itself stay disabled.
    """
    endpoints = normalize_endpoints(allowed_egress)
    if mock and endpoints:
        raise PyreError("Declared endpoints apply to a lab run. A recorded sample has its own.")
    live_pocs = sum((null_poc, sample is not None, user_poc is not None))
    if mock and live_pocs:
        raise PyreError("A PoC runs in the lab. `--mock` replays recorded fixtures.")
    if live_pocs > 1:
        raise PyreError("Choose one: the null PoC, a corpus sample or your own PoC.")
    if not mock and not live_pocs:
        raise PyreError(
            "A live run needs the null PoC (`--null-poc`), a corpus sample (`--sample <id>`) or "
            "your own PoC (`--poc <dir> --poc-command ...`), in the lab. For recorded samples: "
            "`--mock`."
        )
    run_id = store.new_run_id(cve_id) if store else new_run_id(cve_id)
    out: EventSink = sink or NullSink()
    if store is not None:
        out = FanoutSink(out, store.events_sink(run_id))

    def stage(s: Stage) -> None:
        out.emit(StageChanged(run_id=run_id, stage=s))

    out.emit(RunStarted(run_id=run_id, cve_id=cve_id, mode="mock" if mock else "live"))
    try:
        if mock:
            stage(Stage.COLLECT_POC)
            poc = poc_collector.fetch(cve_id, mock=mock)
            stage(Stage.TARGET)
            target = target_builder.build_target(cve_id, mock=mock)
            # Single detonation — observes both roles (target + researcher box) at once.
            stage(Stage.DETONATE)
            result = detonation.detonate(poc, target, run_id=run_id, sink=out, mock=mock)
        else:
            poc, target, result = _live(
                cve_id, run_id, out, store, stage, endpoints, sample, user_poc
            )

        # Two independent axes from the same observation.
        stage(Stage.EXPLOIT_CHECK)
        exploit_result = check_exploit(result.observation, target)
        stage(Stage.THREAT_CHECK)
        threat_result = check_threat(result.observation)
        stage(Stage.VERDICT)
        verdict_report = decide_verdict(cve_id, poc.ref, exploit_result, threat_result)
    except PyreError as exc:
        out.emit(RunFailed(run_id=run_id, error=str(exc)))
        raise

    record = RunRecord(
        run_id=run_id,
        created_at=datetime.now(UTC),
        mode="mock" if mock else "live",
        cve_id=cve_id,
        poc=poc,
        target=target,
        poc_claim=result.poc_claim,
        exit_code=result.exit_code,
        packages=result.packages,
        verdict_report=verdict_report,
    )
    if store is not None:
        store.save(record, result.observation)
        if user_poc is not None:  # the source beside the verdict (static view, code review)
            store.save_poc_files(run_id, user_poc.blobs())
    out.emit(VerdictReady(run_id=run_id, verdict_report=verdict_report))
    return record


def _live(
    cve_id: str,
    run_id: str,
    out: EventSink,
    store: RunStore | None,
    stage: Callable[[Stage], None],
    allowed_egress: Sequence[str] = (),
    sample_id: str | None = None,
    user_poc: UserPoc | None = None,
) -> tuple[PoC, Target, DetonationResult]:
    """Full detonation in the lab: verify the target, then run the null PoC or a corpus sample."""
    from . import corpus, packages
    from .lab.docker_runner import DockerRunner, NullPoc, PocPayload
    from .lab.shell import LocalShell
    from .lab.verify_run import VERIFY_METHOD, verify_cached
    from .net import make_fetcher

    stage(Stage.TARGET)
    plan = target_builder.plan(cve_id, make_fetcher())
    if plan.status != "ready":
        raise PyreError(f"target plan not ready: {'; '.join(plan.problems)}")
    shell = LocalShell()
    raw_root = store.root if store else Path("runs")
    verification = verify_cached(plan, shell, raw_root, sink=NotesOnly(out, run_id))
    target = Target(
        cve_id=plan.cve_id,
        kind="docker",
        ref=f"{plan.variants['vulnerable']} ({plan.config_source})",
        verified_vulnerable=verification.verified,  # unverified → Works can't be measured
        verify_method=VERIFY_METHOD if verification.verified else None,
    )
    stage(Stage.COLLECT_POC)
    payload: PocPayload | None = None
    if user_poc is not None:
        poc = PoC(
            cve_id=plan.cve_id,
            ref=user_poc.ref,
            name=user_poc.name,
            language=user_poc.language(),
            source_hash=user_poc.content_hash(),
        )
        payload = PocPayload(
            ref=user_poc.ref,
            files=user_poc.blobs(),
            argv=tuple(user_poc.argv()),
            timeout_s=user_poc.timeout_s,
            listeners=tuple(user_poc.listeners),
            packages=packages.for_poc(
                user_poc.blobs(), user_poc.packages, make_fetcher(), read_file=user_poc.install
            ),
        )
    elif sample_id is None:
        poc = PoC(cve_id=plan.cve_id, ref=NullPoc().ref, language="python")
    else:
        sample = corpus.get_sample(plan.cve_id, sample_id)
        lang = "javascript" if sample.entrypoint.endswith(".js") else "python"
        poc = PoC(cve_id=plan.cve_id, ref=sample.ref, language=lang)
        payload = PocPayload(
            ref=sample.ref,
            files=sample.files(),
            argv=tuple(sample.argv({})),
            timeout_s=sample.timeout_s,
            listeners=tuple(sample.listeners),
            allowed_egress=tuple(sample.declared_endpoints),
        )
    stage(Stage.DETONATE)
    runner = DockerRunner(
        shell, plan, raw_root=raw_root, payload=payload, allowed_egress=tuple(allowed_egress)
    )
    result = runner.detonate(poc, target, run_id=run_id, sink=out)
    return poc, target, result


def replay(run_id: str, store: RunStore) -> RunRecord:
    """Re-evaluate the saved observation with the CURRENT checks; no detonation.

    The saved verdict is not overwritten, but a replay is a judging too: it adds a line to the
    run's timeline (`judgments.jsonl`) unless the same rules already gave the same result.
    """
    record = store.load_record(run_id)
    observation = store.load_observation(run_id)
    verdict_report = verdict_from_observation(observation, record.target)
    store.record_judgment(run_id, verdict_report, source="replay", saved=record)
    return record.model_copy(update={"verdict_report": verdict_report})


def regressions(store: RunStore) -> list[Regression]:
    """Stored runs whose corner changes under the current checks (nothing is written)."""
    out: list[Regression] = []
    for run_id in store.list_runs():
        try:
            record = store.load_record(run_id)
            observation = store.load_observation(run_id)
        except PyreError:
            continue
        saved = record.verdict_report
        now = verdict_from_observation(observation, record.target)
        if now.verdict is saved.verdict:
            continue
        before, after = {e.kind for e in saved.evidence}, {e.kind for e in now.evidence}
        out.append(
            Regression(
                run_id=run_id,
                cve_id=record.cve_id,
                poc_ref=record.poc.ref,
                saved=saved.verdict,
                now=now.verdict,
                evidence_added=sorted(after - before),
                evidence_lost=sorted(before - after),
            )
        )
    return out
