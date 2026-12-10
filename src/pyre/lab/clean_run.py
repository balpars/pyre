"""Clean check export, the lab steps.

- step 2, `minimize`: the smallest request set that still makes Works HIT on a fresh vulnerable
  target (every single request first, then delta debugging), within a run budget.
- step 5, `validate`: the clean check runs as PYRE's own PoC (ref `clean:<cve>`) on the
  vulnerable, patched and mitigated variants; each run is judged from telemetry, and the
  response-only matcher must agree with it.

Each replay is one fresh, fully sensed detonation through `DockerRunner`, like the verifier.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path

from ..artifacts import Observation, PoC, Target
from ..checks import check_exploit, check_threat
from ..clean_check import (
    CleanCheck,
    CleanCheckError,
    HttpRequest,
    HttpResponse,
    VariantResult,
    derive_matcher,
    extract_requests,
    extract_responses,
    templatize,
)
from ..events import EventSink, NullSink
from ..models import ExploitOutcome
from ..runstore import RunStore, new_run_id
from ..target_builder import TargetPlan
from .docker_runner import DockerRunner, PocPayload
from .shell import Shell

CLEAN_DIR = "clean"
DEFAULT_BUDGET = 12
VARIANTS = ("vulnerable", "patched", "mitigated")
_SCRIPT = Path(__file__).with_name("clean_request.py")

# (requests, variant) -> (observation, run id)
Replay = Callable[[Sequence[HttpRequest], str], tuple[Observation, str]]


def clean_payload(cve_id: str, requests: Sequence[HttpRequest]) -> PocPayload:
    reqs = [r.model_dump(mode="json") for r in requests]
    return PocPayload(
        ref=f"clean:{cve_id.lower()}",
        files={_SCRIPT.name: _SCRIPT.read_text(encoding="utf-8")},
        argv=("python3", _SCRIPT.name, "{TARGET_HOST}", "{TARGET_PORT}", json.dumps(reqs)),
        timeout_s=60.0,
    )


def _lab_target(tp: TargetPlan, variant: str) -> Target:
    # A replay measures Works itself, so the exploit check must not short-circuit on
    # "target not verified" (same as the verifier runs).
    return Target(
        cve_id=tp.cve_id,
        kind="docker",
        ref=f"{tp.variants.get(variant, '?')} ({variant})",
        verified_vulnerable=True,
        verify_method="clean-replay",
    )


Progress = Callable[[str], None]


def _quiet(_line: str) -> None:
    pass


def make_replay(
    shell: Shell,
    tp: TargetPlan,
    raw_root: Path,
    *,
    runner_factory: Callable[..., DockerRunner] = DockerRunner,
    sink: EventSink | None = None,
) -> Replay:
    def replay(requests: Sequence[HttpRequest], variant: str) -> tuple[Observation, str]:
        payload = clean_payload(tp.cve_id, requests)
        run_id = new_run_id(f"clean-{tp.cve_id}-{variant}")
        poc = PoC(cve_id=tp.cve_id, ref=payload.ref, language="python")
        runner = runner_factory(shell, tp, variant=variant, raw_root=raw_root, payload=payload)
        result = runner.detonate(
            poc, _lab_target(tp, variant), run_id=run_id, sink=sink or NullSink()
        )
        return result.observation, run_id

    return replay


def minimize(
    tp: TargetPlan,
    requests: Sequence[HttpRequest],
    replay: Replay,
    *,
    budget: int = DEFAULT_BUDGET,
    progress: Progress = _quiet,
) -> tuple[list[HttpRequest], int]:
    """The smallest subset (in order) that keeps Works HIT; returns it and the runs spent."""
    spent = 0

    def works(subset: Sequence[HttpRequest]) -> bool:
        nonlocal spent
        if spent >= budget:
            raise CleanCheckError(f"minimization ran out of its budget ({budget} lab runs)")
        spent += 1
        progress(f"Minimizing: {len(subset)} of {len(reqs)} requests on a fresh vulnerable target…")
        obs, _ = replay(subset, "vulnerable")
        hit = check_exploit(obs, _lab_target(tp, "vulnerable")).outcome is ExploitOutcome.HIT
        progress(f"  → Works {'hit' if hit else 'miss'}")
        return hit

    reqs = list(requests)
    if not reqs:
        raise CleanCheckError("no HTTP request reached the target")
    if len(reqs) == 1:
        progress("One request reached the target: already minimal.")
        return reqs, 0  # already minimal; validation proves it works
    for r in reqs:
        if works([r]):
            return [r], spent
    current = _ddmin(reqs, works)
    return current, spent


def _ddmin(
    reqs: list[HttpRequest], works: Callable[[Sequence[HttpRequest]], bool]
) -> list[HttpRequest]:
    if not works(reqs):
        raise CleanCheckError("replaying all captured requests does not reproduce Works HIT")
    n = 2
    while len(reqs) >= 2:
        size = max(1, len(reqs) // n)
        chunks = [reqs[i : i + size] for i in range(0, len(reqs), size)]
        reduced = False
        for i in range(len(chunks)):
            complement = [r for j, c in enumerate(chunks) if j != i for r in c]
            if complement and works(complement):
                reqs, n, reduced = complement, max(n - 1, 2), True
                break
        if not reduced:
            if n >= len(reqs):
                break
            n = min(len(reqs), n * 2)
    return reqs


def validate(
    tp: TargetPlan, check: CleanCheck, replay: Replay, *, progress: Progress = _quiet
) -> CleanCheck:
    """Run the check on all variants; derive the matcher from their responses; record it all."""
    observed: dict[str, tuple[Observation, str]] = {}
    for variant in VARIANTS:
        if variant in tp.variants:
            progress(f"Validating on a fresh {variant} target (sensors on)…")
            observed[variant] = replay(check.lab_requests(), variant)
    if "vulnerable" not in observed:
        raise CleanCheckError("the target plan has no vulnerable variant")
    last: dict[str, HttpResponse | None] = {}
    for v, (o, _) in observed.items():
        responses = extract_responses(o)
        last[v] = responses[-1] if responses else None
    matcher = derive_matcher(last["vulnerable"], [r for v, r in last.items() if v != "vulnerable"])
    word = f' + "{matcher.word}"' if matcher.word else ""
    progress(f"Matcher from the responses: status {matcher.status}{word}")
    results = []
    for variant, (obs, run_id) in observed.items():
        resp = last[variant]
        results.append(
            VariantResult(
                variant=variant,
                run_id=run_id,
                works=check_exploit(obs, _lab_target(tp, variant)).outcome.value,
                threat=check_threat(obs).outcome.value,
                status=resp.status if resp else None,
                matcher_hit=matcher.matches(resp),
            )
        )
        r = results[-1]
        progress(
            f"  {variant}: Works {r.works} · Threat {r.threat} · status {r.status} · "
            f"{'match' if r.matcher_hit else 'no match'}"
        )
    return check.model_copy(update={"matcher": matcher, "validation": results})


def build(
    run_id: str,
    store: RunStore,
    tp: TargetPlan,
    replay: Replay,
    *,
    budget: int = DEFAULT_BUDGET,
    progress: Progress = _quiet,
) -> CleanCheck:
    """Steps 1, 2, 4, 5 for a saved run (the caller renders and saves)."""
    record = store.load_record(run_id)
    obs = store.load_observation(run_id)
    report = record.verdict_report
    if report.exploit_result.outcome is not ExploitOutcome.HIT:
        raise CleanCheckError(
            f"run {run_id} is {report.verdict.value}: Works is not a hit, so there is no working "
            "request to build a check from"
        )
    requests = extract_requests(obs)
    progress(f"Found {len(requests)} request(s) that reached the target in run {run_id}.")
    minimal, spent = minimize(tp, requests, replay, budget=budget, progress=progress)
    templated, variables = templatize(minimal, obs)
    check = CleanCheck(
        cve_id=record.verdict_report.cve_id,
        source_run=run_id,
        source_verdict=report.verdict.value,
        impact=report.exploit_result.impact,
        requests=templated,
        variables=variables,
        minimize_runs=spent,
    )
    return validate(tp, check, replay, progress=progress)


def save(check: CleanCheck, run_dir: Path) -> dict[str, Path]:
    """Write check.json and, if the check validated, the three exports."""
    from ..clean_check import to_metasploit, to_nasl, to_nuclei

    out_dir = run_dir / CLEAN_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {"check": out_dir / "check.json"}
    files["check"].write_text(check.model_dump_json(indent=2), encoding="utf-8")
    if check.validated:
        stem = check.cve_id.lower().replace("-", "_")
        for key, name, render in (
            ("nuclei", f"{check.check_id()}.yaml", to_nuclei),
            ("metasploit", f"pyre_{stem}.rb", to_metasploit),
            ("nasl", f"pyre_{stem}.nasl", to_nasl),
        ):
            files[key] = out_dir / name
            files[key].write_text(render(check), encoding="utf-8")
    return files
