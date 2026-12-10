"""Lifecycle events — JSONL round trip and sink composition."""

from __future__ import annotations

from pathlib import Path

from pyre.artifacts import Event, EventKind, Role
from pyre.events import (
    FanoutSink,
    JsonlSink,
    ListSink,
    PipelineEvent,
    PocExited,
    RunFailed,
    RunStarted,
    Stage,
    StageChanged,
    TelemetryObserved,
    parse_event,
)


def _samples() -> list[PipelineEvent]:
    return [
        RunStarted(run_id="r", cve_id="cve-x", mode="mock"),
        StageChanged(run_id="r", stage=Stage.DETONATE),
        TelemetryObserved(
            run_id="r",
            event=Event(role=Role.RESEARCHER, kind=EventKind.CONNECT, dst="203.0.113.5:443"),
        ),
        PocExited(run_id="r", exit_code=0, claim_tail="[+] pwned — uid=0(root)"),
        RunFailed(run_id="r", error="boom"),
    ]


def test_event_roundtrip_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    sink = JsonlSink(path)
    samples = _samples()
    for e in samples:
        sink.emit(e)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [parse_event(line) for line in lines] == samples


def test_fanout_reaches_every_sink() -> None:
    a, b = ListSink(), ListSink()
    FanoutSink(a, b).emit(_samples()[0])
    assert len(a.events) == len(b.events) == 1
