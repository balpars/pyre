"""Observation v2 — raw event vocabulary, marked events, schema version."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from pyre.artifacts import Event, EventKind, Observation, Role, SensorCheck


def _obs(events: list[Event]) -> Observation:
    return Observation(
        run_id="r1",
        cve_id="cve-x",
        poc_ref="poc",
        target_hosts=["10.88.0.2"],
        sensor_check=SensorCheck(researcher_ok=True, target_ok=True),
        events=events,
    )


def test_marked_event_excluded_by_default() -> None:
    marked = Event(role=Role.RESEARCHER, kind=EventKind.EXEC, attrs={"pyre_marker": True})
    plain = Event(role=Role.RESEARCHER, kind=EventKind.EXEC, binary="/usr/bin/id")
    obs = _obs([marked, plain])
    assert marked.marked and not plain.marked
    assert obs.by_role(Role.RESEARCHER) == [plain]
    assert obs.by_role(Role.RESEARCHER, include_marked=True) == [marked, plain]


def test_observation_rejects_old_schema() -> None:
    with pytest.raises(ValidationError):
        Observation.model_validate({**_obs([]).model_dump(), "schema_version": 1})


def test_unknown_event_kind_rejected() -> None:
    with pytest.raises(ValidationError):
        Event.model_validate({"role": "target", "kind": "command_exec"})
