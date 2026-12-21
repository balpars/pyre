"""Lifecycle events and sinks — the core's only channel to the outside world.

The core does not write to the console; it reports progress to an `EventSink` with the
events defined here. The CLI renders them with rich, the run store writes them to
`events.jsonl`, later a web server subscribes to the same stream (SSE/WebSocket).

Telemetry (raw Event) is kept apart from the lifecycle: `TelemetryObserved` is for live
display; the verdict is always made from the full Observation at the end of the run.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, Field, TypeAdapter

from .artifacts import Event
from .models import VerdictReport


def _now() -> datetime:
    return datetime.now(UTC)


class Stage(str, Enum):
    COLLECT_POC = "collect_poc"
    TARGET = "target"
    DETONATE = "detonate"
    EXPLOIT_CHECK = "exploit_check"
    THREAT_CHECK = "threat_check"
    VERDICT = "verdict"


class _Base(BaseModel):
    run_id: str
    ts: datetime = Field(default_factory=_now)


class RunStarted(_Base):
    type: Literal["run_started"] = "run_started"
    cve_id: str
    mode: Literal["mock", "live", "replay"]


class StageChanged(_Base):
    type: Literal["stage_changed"] = "stage_changed"
    stage: Stage


class ProgressNote(_Base):
    """What a long step is doing, for the person watching (never evidence)."""

    type: Literal["note"] = "note"
    text: str


class TelemetryObserved(_Base):
    type: Literal["telemetry"] = "telemetry"
    event: Event


class PocExited(_Base):
    type: Literal["poc_exited"] = "poc_exited"
    exit_code: int | None = None
    claim_tail: str | None = None  # the PoC's own claim — display only


class VerdictReady(_Base):
    type: Literal["verdict_ready"] = "verdict_ready"
    verdict_report: VerdictReport


class RunFailed(_Base):
    type: Literal["run_failed"] = "run_failed"
    error: str


PipelineEvent = Annotated[
    RunStarted
    | StageChanged
    | ProgressNote
    | TelemetryObserved
    | PocExited
    | VerdictReady
    | RunFailed,
    Field(discriminator="type"),
]
_ADAPTER: TypeAdapter[PipelineEvent] = TypeAdapter(PipelineEvent)


def parse_event(line: str) -> PipelineEvent:
    return _ADAPTER.validate_json(line)


class EventSink(Protocol):
    def emit(self, event: PipelineEvent) -> None: ...


class NullSink:
    def emit(self, event: PipelineEvent) -> None:
        return None


class ListSink:
    def __init__(self) -> None:
        self.events: list[PipelineEvent] = []

    def emit(self, event: PipelineEvent) -> None:
        self.events.append(event)


class NotesOnly:
    """Passes a side run's progress notes on to the run it belongs to, and nothing else."""

    def __init__(self, out: EventSink, run_id: str) -> None:
        self._out = out
        self._run_id = run_id

    def emit(self, event: PipelineEvent) -> None:
        if isinstance(event, ProgressNote):
            self._out.emit(event.model_copy(update={"run_id": self._run_id}))


class JsonlSink:
    """Appends each event to the file as a JSON line (UTF-8)."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path

    def emit(self, event: PipelineEvent) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(event.model_dump_json() + "\n")


class FanoutSink:
    def __init__(self, *sinks: EventSink) -> None:
        self._sinks = sinks

    def emit(self, event: PipelineEvent) -> None:
        for sink in self._sinks:
            sink.emit(event)
