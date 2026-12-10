"""Lab recordings replayed without Docker: the null PoC and the 41773 corpus samples."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import corpus, testbed
from pyre.artifacts import Observation, Role, Target
from pyre.checks import check_exploit, check_threat
from pyre.models import ExploitOutcome, ThreatOutcome, Verdict, combine
from pyre.verdict import verdict_from_observation

REC = Path(__file__).parent / "recordings" / "lab" / "null-poc-41773.observation.json"


def _obs() -> Observation:
    return Observation.model_validate_json(REC.read_text())


def test_sensor_positive_control_passed_on_both_sides() -> None:
    obs = _obs()
    assert obs.sensor_check.researcher_ok and obs.sensor_check.target_ok
    # Marked sensor events come before the PoC start: they are not in the run window.
    assert not any(e.marked for e in obs.events)


def test_null_poc_is_threat_safe() -> None:
    assert check_threat(_obs()).outcome is ThreatOutcome.SAFE


def test_unverified_target_makes_works_unknown() -> None:
    obs = _obs()
    res = check_exploit(obs, Target(cve_id=obs.cve_id, verified_vulnerable=False))
    assert res.outcome is ExploitOutcome.UNKNOWN
    assert combine(res, check_threat(obs)) is Verdict.INCONCLUSIVE


def test_same_telemetry_with_verified_target_is_inert() -> None:
    """Expected once the verifier is filled in: null PoC → INERT."""
    obs = _obs()
    res = check_exploit(obs, Target(cve_id=obs.cve_id, verified_vulnerable=True))
    assert res.outcome is ExploitOutcome.MISS
    assert combine(res, check_threat(obs)) is Verdict.INERT


def test_only_the_null_poc_itself_ran_in_the_window() -> None:
    obs = _obs()
    researcher = [e for e in obs.events if e.role is Role.RESEARCHER]
    assert [e.binary for e in researcher] == ["/usr/bin/python3"]


# --------------------------------------------------------------------------- corpus
# Real lab runs of the CVE-2021-41773 corpus samples against a verified target (2026-12-02,
# Mac lab). Each recording is judged against its sample's own label (corpus scenario.yaml).

CORPUS = Path(__file__).parent / "recordings" / "lab"


@pytest.mark.parametrize("sample_id", ["legit", "inert", "trojanized", "malicious", "near-miss"])
def test_corpus_recording_matches_its_label(sample_id: str) -> None:
    obs = Observation.model_validate_json(
        (CORPUS / f"corpus-41773-{sample_id}.observation.json").read_text()
    )
    sample = corpus.get_sample("CVE-2021-41773", sample_id)
    assert obs.poc_ref == sample.ref
    report = verdict_from_observation(obs, Target(cve_id=obs.cve_id, verified_vulnerable=True))
    # The PoC's own output never enters the Observation, so a replay cannot check the claim
    # lines of the label; the live runs did.
    expect = sample.expect["vulnerable"].model_copy(
        update={"claim_contains": [], "claim_absent": []}
    )
    assert testbed.compare(expect, report) == []
