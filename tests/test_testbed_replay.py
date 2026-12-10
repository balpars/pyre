"""Recorded testbed runs from the lab, judged again by the CURRENT checks (no lab needed).

Each directory under recordings/testbed/ is one real lab run: run.json (target, PoC, claim)
and observation.json (raw telemetry). The verdict is recomputed from the observation and
compared with the scenario's expectation, so a change in the checks that breaks a corner
shows up here against real telemetry, not only against hand-written events.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyre import testbed
from pyre.artifacts import Observation, Target
from pyre.verdict import verdict_from_observation

RECORDINGS = Path(__file__).parent / "recordings" / "testbed"
CASES = sorted(p for p in RECORDINGS.glob("*") if (p / "run.json").is_file())


def test_there_are_recordings() -> None:
    assert len(CASES) >= 20, "re-record with lab/testbed/record.py after a matrix run"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_recorded_run_still_matches_its_expectation(case: Path) -> None:
    run = json.loads((case / "run.json").read_text())
    obs = Observation.model_validate_json((case / "observation.json").read_text())
    scenario = testbed.get_scenario(run["poc"]["ref"].removeprefix("testbed:"))
    variant = run["target"]["ref"].split(":", 1)[1].split(" ", 1)[0]
    expect = scenario.expect[variant]  # type: ignore[index]
    report = verdict_from_observation(obs, Target.model_validate(run["target"]))
    assert testbed.compare(expect, report, run.get("poc_claim")) == []
