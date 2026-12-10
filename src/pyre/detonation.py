"""Detonation — run the PoC in an isolated two-role environment (target + researcher box),
collect observations.

Contract: the runner produces only FACTS (raw events + run context) and returns the PoC's
own claim separately. Evaluation happens in the checks; never here.

Phase 1 status:
  MockRunner     replays the recorded Observation from the fixture (no Docker).
  DockerRunner   Docker + Tetragon + gateway/sinkhole in the lab VM (`lab/docker_runner.py`).

The mock and real runners SHARE the SandboxRunner interface; when changing it, change
both together.
"""

from __future__ import annotations

from typing import Any, Protocol

from ._fixtures import load_fixture
from .artifacts import DetonationResult, Observation, PoC, Target
from .errors import NotReadyError
from .events import EventSink, PocExited, TelemetryObserved

_CLAIM_TAIL = 400


class SandboxRunner(Protocol):
    """Common interface of the real and mock detonation runners."""

    def detonate(
        self, poc: PoC, target: Target, *, run_id: str, sink: EventSink
    ) -> DetonationResult: ...


class MockRunner:
    """Replays the recorded observation from the fixture, emitting events like a live run."""

    def detonate(
        self, poc: PoC, target: Target, *, run_id: str, sink: EventSink
    ) -> DetonationResult:
        fx: dict[str, Any] = load_fixture(poc.cve_id)
        obs = Observation.model_validate(
            {**fx["observation"], "run_id": run_id, "cve_id": poc.cve_id, "poc_ref": poc.ref}
        )
        for event in obs.events:
            sink.emit(TelemetryObserved(run_id=run_id, event=event))
        claim: str | None = fx.get("poc_claim")
        exit_code: int | None = fx.get("exit_code")
        sink.emit(PocExited(run_id=run_id, exit_code=exit_code, claim_tail=_tail(claim)))
        return DetonationResult(observation=obs, poc_claim=claim, exit_code=exit_code)


def detonate(
    poc: PoC, target: Target, *, run_id: str, sink: EventSink, mock: bool = False
) -> DetonationResult:
    runner: SandboxRunner
    if mock:
        runner = MockRunner()
    else:
        raise NotReadyError(
            "Live detonation (DockerRunner) runs in the lab (`pyre run --null-poc`, `--sample` or `--poc`); use `--mock` here."
        )
    return runner.detonate(poc, target, run_id=run_id, sink=sink)


def _tail(text: str | None) -> str | None:
    if text is None:
        return None
    return text[-_CLAIM_TAIL:]
