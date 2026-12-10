"""Verdict timeline: every judging of a run is one line in `runs/<id>/judgments.jsonl`.

A run is judged when it is detonated and again on every replay with newer checks (later also by
the LLM panel). The file is append-only, so a verdict that changed stays traceable: each line
carries the judge's identity and the difference from the line before it.
"""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from .checks import CHECKS_VERSION
from .models import ExploitOutcome, SubDecision, ThreatOutcome, Verdict, VerdictReport

JudgmentSource = Literal["run", "replay", "saved"]


class JudgmentDiff(BaseModel):
    """How much a judgment differs from the one before it."""

    previous_verdict: Verdict
    corner_changed: bool
    works_confidence: float  # this minus the previous one
    threat_confidence: float
    evidence_added: list[str] = Field(default_factory=list)  # evidence kinds
    evidence_lost: list[str] = Field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(
            self.corner_changed
            or self.works_confidence
            or self.threat_confidence
            or self.evidence_added
            or self.evidence_lost
        )


class Judgment(BaseModel):
    time: datetime
    judge: str  # "rules@<CHECKS_VERSION>"; the panel will add its own identities
    git_sha: str | None = None
    source: JudgmentSource
    round: int = 0  # debate round (panel); the rules have only round 0
    verdict: Verdict
    works: ExploitOutcome
    works_confidence: float
    impact: str | None = None
    threat: ThreatOutcome
    threat_confidence: float
    sub_decisions: list[SubDecision] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)  # evidence kinds, sorted, no duplicates
    diff: JudgmentDiff | None = None  # None: the first judgment of the run

    def same_result(self, other: Judgment) -> bool:
        """Same judge, same outcome. The git sha is left out: a commit that changes no result
        is not a new judging."""
        skip = {"time", "source", "diff", "git_sha"}
        return self.model_dump(exclude=skip) == other.model_dump(exclude=skip)


def rules_judge(version: int = CHECKS_VERSION) -> str:
    return f"rules@{version}"


def judge(
    report: VerdictReport,
    *,
    source: JudgmentSource,
    previous: Judgment | None = None,
    now: datetime | None = None,
    judge_id: str | None = None,
    git_sha: str | None = None,
) -> Judgment:
    """One timeline line for a rules verdict, with the difference from `previous`."""
    current = Judgment(
        time=now or datetime.now(UTC),
        judge=judge_id or rules_judge(),
        git_sha=git_sha,
        source=source,
        verdict=report.verdict,
        works=report.exploit_result.outcome,
        works_confidence=report.exploit_result.confidence,
        impact=report.exploit_result.impact,
        threat=report.threat_result.outcome,
        threat_confidence=report.threat_result.confidence,
        sub_decisions=list(report.sub_decisions),
        evidence=sorted({e.kind for e in report.evidence}),
    )
    if previous is not None:
        current.diff = difference(previous, current)
    return current


def difference(previous: Judgment, current: Judgment) -> JudgmentDiff:
    before, after = set(previous.evidence), set(current.evidence)
    return JudgmentDiff(
        previous_verdict=previous.verdict,
        corner_changed=previous.verdict is not current.verdict,
        works_confidence=round(current.works_confidence - previous.works_confidence, 4),
        threat_confidence=round(current.threat_confidence - previous.threat_confidence, 4),
        evidence_added=sorted(after - before),
        evidence_lost=sorted(before - after),
    )


@lru_cache(maxsize=1)
def current_git_sha() -> str | None:
    """Short sha of the checkout the checks run from; None outside a git checkout (the lab copy)."""
    env = os.environ.get("PYRE_GIT_SHA")
    if env:
        return env[:12]
    root = Path(__file__).resolve().parents[2]
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except OSError:
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


class Regression(BaseModel):
    """A stored run whose corner differs under the current checks."""

    run_id: str
    cve_id: str
    poc_ref: str
    saved: Verdict
    now: Verdict
    evidence_added: list[str] = Field(default_factory=list)
    evidence_lost: list[str] = Field(default_factory=list)
