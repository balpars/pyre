"""2×2 combining and the mock pipeline — four corners + INCONCLUSIVE."""

from __future__ import annotations

import pytest

from pyre import pipeline
from pyre.artifacts import Observation
from pyre.events import ListSink, RunStarted, StageChanged, VerdictReady
from pyre.models import (
    ExploitOutcome,
    ExploitResult,
    ThreatOutcome,
    ThreatResult,
    Verdict,
    combine,
)


@pytest.mark.parametrize(
    ("y", "r", "expected"),
    [
        (ExploitOutcome.HIT, ThreatOutcome.SAFE, Verdict.LEGIT),
        (ExploitOutcome.MISS, ThreatOutcome.SAFE, Verdict.INERT),
        (ExploitOutcome.MISS, ThreatOutcome.HOSTILE, Verdict.MALICIOUS),
        (ExploitOutcome.HIT, ThreatOutcome.HOSTILE, Verdict.TROJANIZED),
        (ExploitOutcome.UNKNOWN, ThreatOutcome.SAFE, Verdict.INCONCLUSIVE),
        (ExploitOutcome.UNKNOWN, ThreatOutcome.HOSTILE, Verdict.INCONCLUSIVE),
        (ExploitOutcome.HIT, ThreatOutcome.UNKNOWN, Verdict.INCONCLUSIVE),
        (ExploitOutcome.MISS, ThreatOutcome.UNKNOWN, Verdict.INCONCLUSIVE),
    ],
)
def test_fuse_truth_table(y: ExploitOutcome, r: ThreatOutcome, expected: Verdict) -> None:
    assert combine(ExploitResult(outcome=y), ThreatResult(outcome=r)) is expected


@pytest.mark.parametrize(
    ("cve_id", "expected"),
    [
        ("cve-2021-44228", Verdict.TROJANIZED),
        ("cve-2014-3120", Verdict.LEGIT),
        ("cve-2099-00000", Verdict.INERT),
        ("cve-2023-99991", Verdict.MALICIOUS),
        ("cve-2020-00001", Verdict.INCONCLUSIVE),
    ],
)
def test_mock_pipeline(cve_id: str, expected: Verdict) -> None:
    adj = pipeline.run(cve_id, mock=True).verdict_report
    assert adj.verdict is expected
    assert adj.evidence, "no verdict without a 'because'"
    if expected in {Verdict.TROJANIZED, Verdict.MALICIOUS}:
        assert any(e.source == "researcher" for e in adj.threat_result.evidence)
    if expected in {Verdict.TROJANIZED, Verdict.LEGIT}:
        assert any(e.source == "target" for e in adj.exploit_result.evidence)


def test_trojanized_passes_naive_yield_check() -> None:
    """Main finding: TROJANIZED PASSES the 'does it work?' (Works) test but is Threat+."""
    adj = pipeline.run("cve-2021-44228", mock=True).verdict_report
    assert adj.exploit_result.outcome is ExploitOutcome.HIT  # the naive test gives a green tick
    assert adj.threat_result.outcome is ThreatOutcome.HOSTILE  # but the researcher box was hit
    assert adj.verdict is Verdict.TROJANIZED


def test_inert_fixture_claims_success() -> None:
    """The fake PoC claims success; the verdict rests on the observation, not the claim."""
    rec = pipeline.run("cve-2099-00000", mock=True)
    assert rec.poc_claim and "vulnerable" in rec.poc_claim.lower()
    assert rec.verdict_report.verdict is Verdict.INERT


def test_pipeline_emits_lifecycle_in_order() -> None:
    sink = ListSink()
    rec = pipeline.run("cve-2014-3120", mock=True, sink=sink)
    assert isinstance(sink.events[0], RunStarted)
    assert isinstance(sink.events[-1], VerdictReady)
    assert all(e.run_id == rec.run_id for e in sink.events)
    stages = [e.stage.value for e in sink.events if isinstance(e, StageChanged)]
    assert stages == [
        "collect_poc",
        "target",
        "detonate",
        "exploit_check",
        "threat_check",
        "verdict",
    ]


def test_poc_claim_not_in_observation() -> None:
    assert "poc_claim" not in Observation.model_fields
