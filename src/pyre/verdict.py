"""Verdict: combines the results of the two checks into the final verdict.

The combining logic is in models.combine(). This wraps it in a VerdictReport object and is
the single place for the confidence-score calibration / conflict resolution coming later.
"""

from __future__ import annotations

from .artifacts import Observation, Target
from .checks import check_exploit, check_threat
from .models import ExploitResult, SubDecision, ThreatResult, Verdict, VerdictReport, combine


def verdict_from_observation(observation: Observation, target: Target) -> VerdictReport:
    """Re-evaluate an observation from scratch (replay): two independent checks + 2×2 combining."""
    return decide_verdict(
        observation.cve_id,
        observation.poc_ref,
        check_exploit(observation, target),
        check_threat(observation),
    )


def decide_verdict(
    cve_id: str,
    poc_ref: str,
    exploit_result: ExploitResult,
    threat_result: ThreatResult,
) -> VerdictReport:
    verdict: Verdict = combine(exploit_result, threat_result)
    return VerdictReport(
        cve_id=cve_id,
        poc_ref=poc_ref,
        verdict=verdict,
        exploit_result=exploit_result,
        threat_result=threat_result,
        sub_decisions=sub_decisions(exploit_result, threat_result),
    )


def sub_decisions(exploit_result: ExploitResult, threat_result: ThreatResult) -> list[SubDecision]:
    """Boundary cases raised by the evidence, in declaration order; the corner stays 2×2."""
    kinds = {e.kind for e in [*exploit_result.evidence, *threat_result.evidence]}
    return [s for s in SubDecision if s.value in kinds]
