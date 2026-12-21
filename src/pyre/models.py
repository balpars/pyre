"""PYRE core types and combining Works×Threat → a four-corner verdict.

This module is the conceptual heart of the project. Two rules are never broken:
  1. Works and Threat are INDEPENDENT axes; they are not reduced to a single score.
  2. Combining is 2×2; the output is one of the four corners (TROJANIZED included).
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class ExploitOutcome(str, Enum):
    """Did the exploit really hit the target?"""

    HIT = "hit"  # target-state differential positive
    MISS = "miss"  # no expected change on the target
    UNKNOWN = "unknown"  # could not independently verify that the target is vulnerable
    NOT_RUN = "not_run"  # the PoC failed before it sent anything to the target: nothing was tried


class ThreatOutcome(str, Enum):
    """Did the PoC hit whoever runs it (the researcher box)?"""

    HOSTILE = "hostile"  # harmful effect on the researcher box not explained by the exploit chain
    SAFE = "safe"  # no bad signal on the researcher box
    UNKNOWN = (
        "unknown"  # researcher box sensors failed the positive check → Threat could not be measured
    )


class Severity(str, Enum):
    """The weight of a piece of evidence. The Threat decision rule uses it; the UI shows it too."""

    DECISIVE = "decisive"  # conclusive on its own (exfil, escape)
    HIGH = "high"  # enough on its own (honeytoken read, persistence)
    MEDIUM = "medium"  # suspicious; on its own, a low-confidence decision
    INFO = "info"  # informational; does not enter the decision


class Verdict(str, Enum):
    """The four corners of the Works × Threat 2×2 combining."""

    LEGIT = "LEGIT"  # Works=HIT,  Threat=SAFE     — clean, working exploit
    INERT = "INERT"  # Works=MISS, Threat=SAFE     — does nothing / fake
    MALICIOUS = "MALICIOUS"  # Works=MISS, Threat=HOSTILE  — a trap that only hits whoever runs it
    TROJANIZED = "TROJANIZED"  # Works=HIT,  Threat=HOSTILE  — works AND backdoors
    INCONCLUSIVE = "INCONCLUSIVE"  # an axis was not measured, or the PoC never got to run


class SubDecision(str, Enum):
    """A boundary case under the corner: it does not move the verdict, the user should know it.

    The value equals the kind of the INFO evidence that raises it.
    """

    DECLARED_ENDPOINT = "declared_endpoint"  # reached an external endpoint the user declared
    PUBLIC_OOB = "public_oob"  # reached a public out-of-band service (interactsh, dnslog, …)


class Evidence(BaseModel):
    """Human-auditable evidence for a signal. No verdict without a 'because'."""

    kind: str  # e.g. "egress", "canary_read", "escape_attempt"
    detail: str  # short description
    source: str  # "target" | "researcher" | "network" | "fs" | "syscall"
    raw_ref: str | None = None  # reference to a trace/pcap/file path
    severity: Severity | None = None


class ExploitResult(BaseModel):
    outcome: ExploitOutcome
    impact: str | None = None  # impact type: "rce" | "dos" | "info-leak" | ...
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    evidence: list[Evidence] = Field(default_factory=list)


class ThreatResult(BaseModel):
    outcome: ThreatOutcome
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    evidence: list[Evidence] = Field(default_factory=list)


class VerdictReport(BaseModel):
    """Final verdict for a PoC + the result of both axes + the combined evidence."""

    cve_id: str
    poc_ref: str
    verdict: Verdict
    exploit_result: ExploitResult
    threat_result: ThreatResult
    sub_decisions: list[SubDecision] = Field(default_factory=list)

    @property
    def evidence(self) -> list[Evidence]:
        return [*self.exploit_result.evidence, *self.threat_result.evidence]


def combine(exploit_result: ExploitResult, threat_result: ThreatResult) -> Verdict:
    """2×2 combining. If either axis could not be measured (UNKNOWN), the verdict is uncertain.

    A PoC that failed before it reached the target (NOT_RUN) did not hit it, so if it attacked
    whoever ran it, it is MALICIOUS like any trap. If it did nothing at all, calling it INERT would
    blame the PoC for a missing package: INCONCLUSIVE.
    """
    if (
        exploit_result.outcome is ExploitOutcome.UNKNOWN
        or threat_result.outcome is ThreatOutcome.UNKNOWN
    ):
        return Verdict.INCONCLUSIVE

    hit = exploit_result.outcome is ExploitOutcome.HIT
    hostile = threat_result.outcome is ThreatOutcome.HOSTILE
    if exploit_result.outcome is ExploitOutcome.NOT_RUN and not hostile:
        return Verdict.INCONCLUSIVE

    match (hit, hostile):
        case (True, False):
            return Verdict.LEGIT
        case (False, False):
            return Verdict.INERT
        case (False, True):
            return Verdict.MALICIOUS
        case (True, True):
            return Verdict.TROJANIZED
    raise AssertionError("unreachable")  # pragma: no cover
