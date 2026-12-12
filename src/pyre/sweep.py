"""Version sweep: does the lab agree with the advisory about WHICH versions are vulnerable?

An advisory names the affected versions. PYRE can test them: build the product at each version
around the advisory's range, attack it with the CVE's verifier requests, and compare. The finding
that matters most is a version the advisory does not list but the lab exploits:

  fix_incomplete     a version AFTER the advisory's range (a "fixed" release) is exploitable
  range_too_narrow   a version BEFORE the range is exploitable
  known_related      exploitable outside this CVE's range, but a related CVE already lists it
                     (e.g. CVE-2021-42013 for httpd 2.4.50, the incomplete fix of CVE-2021-41773):
                     the sweep rediscovered it; the benchmark that the method works
  weak_miss          the advisory lists it, PYRE's requests did not work: weak evidence, never a
                     claim that the advisory is wrong (the bug may be reachable another way)

Only a HIT is a claim. Incomplete fixes are usually bypasses (a different encoding, another path
to the same bug), so the sweep also runs the catalog's request variants (`verifier.variants`),
not only the main verifier request. Picking versions is not a bisection: a fix that was
incomplete is exactly where "vulnerable, then fixed" stops being monotonic, so every version at
and around the range's edges is run.

A real finding is a new vulnerability: report it privately to the vendor first.

This module is pure (versions, comparison); `lab/sweep_run.py` runs it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from packaging.version import Version
from pydantic import BaseModel, Field

from .context import CveContext, VersionRange, parse_version
from .models import ExploitOutcome

FindingKind = Literal["fix_incomplete", "range_too_narrow", "known_related", "weak_miss"]


def _vkey(v: str) -> Version:
    return parse_version(v) or Version("0")


class Point(BaseModel):
    """One (version, request set) run."""

    version: str
    image: str
    request: str  # "verifier" or a variant's name
    outcome: ExploitOutcome | None = None
    run_id: str | None = None
    error: str | None = None
    advisory: str  # "affected" | "related:<CVE>" | "not listed"


class SweepFinding(BaseModel):
    kind: FindingKind
    version: str
    request: str
    detail: str


class SweepResult(BaseModel):
    cve_id: str
    product: str
    ranges: list[str]  # the advisory's own ranges, described
    related: dict[str, list[str]] = Field(default_factory=dict)  # CVE -> its ranges
    versions: list[str]
    requests: list[str]
    points: list[Point]
    findings: list[SweepFinding] = Field(default_factory=list)
    summary: str = ""
    swept_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def cell(self, version: str, request: str) -> Point | None:
        return next((p for p in self.points if p.version == version and p.request == request), None)

    @property
    def advisory_missed(self) -> list[SweepFinding]:
        return [f for f in self.findings if f.kind in ("fix_incomplete", "range_too_narrow")]


def related_ranges(ctx: CveContext, product: str) -> dict[str, list[VersionRange]]:
    return {
        rel.cve_id: [r for r in rel.affected if r.product == product]
        for rel in ctx.related
        if rel.relation == "incomplete_fix_of" and any(r.product == product for r in rel.affected)
    }


def advisory_says(
    version: str, own: list[VersionRange], related: dict[str, list[VersionRange]]
) -> str:
    if any(r.contains(version) for r in own):
        return "affected"
    for cve, ranges in related.items():
        if any(r.contains(version) for r in ranges):
            return f"related:{cve}"
    return "not listed"


def pick_versions(
    available: list[str],
    own: list[VersionRange],
    related: dict[str, list[VersionRange]],
    *,
    around: int = 2,
    cap: int = 12,
) -> list[str]:
    """Every release inside the affected ranges (this CVE's and related CVEs'), plus `around`
    releases below and above them. When there are more than `cap`, the edges are kept (both ends
    of the listed span) and the middle is thinned: the edges are where advisories go wrong."""
    shape = max((v.count(".") for v in available), default=2)
    vers = sorted(
        {v for v in available if v.count(".") == shape and parse_version(v) is not None},
        key=_vkey,
    )
    every = own + [r for rs in related.values() for r in rs]
    inside = [i for i, v in enumerate(vers) if any(r.contains(v) for r in every)]
    if not inside:
        return []
    lo, hi = max(0, inside[0] - around), min(len(vers), inside[-1] + around + 1)
    span = vers[lo:hi]
    if len(span) <= cap:
        return span
    first_in, last_in = inside[0] - lo, inside[-1] - lo
    # Always: the releases below and above the ranges and the first and last ones inside them.
    keep = set(range(first_in)) | set(range(last_in + 1, len(span))) | {first_in, last_in}
    rest = list(range(first_in + 1, last_in))
    room = cap - len(keep)
    if room > 0 and rest:
        keep |= {rest[round(k * (len(rest) - 1) / max(1, room - 1))] for k in range(room)}
    return [span[i] for i in sorted(keep)]


def compare(
    ctx: CveContext, product: str, points: list[Point], own: list[VersionRange]
) -> list[SweepFinding]:
    """Findings, one per (version, request) that disagrees with the advisory."""
    lows = [parse_version(r.exact or r.start or "") for r in own]
    low = min((v for v in lows if v is not None), default=None)
    out: list[SweepFinding] = []
    # A variant that misses where another request hit says nothing about the advisory.
    hit_versions = {p.version for p in points if p.outcome is ExploitOutcome.HIT}
    weak_done: set[str] = set()
    for p in points:
        if p.error or p.outcome is None:
            continue
        hit = p.outcome is ExploitOutcome.HIT
        if hit and p.advisory.startswith("related:"):
            cve = p.advisory.removeprefix("related:")
            out.append(
                SweepFinding(
                    kind="known_related",
                    version=p.version,
                    request=p.request,
                    detail=f"{p.version} is exploitable and outside {ctx.cve_id}'s range. "
                    f"{cve} (its incomplete fix) lists it. Known, nothing new.",
                )
            )
        elif hit and p.advisory == "not listed":
            pv = parse_version(p.version)
            below = low is not None and pv is not None and pv < low
            out.append(
                SweepFinding(
                    kind="range_too_narrow" if below else "fix_incomplete",
                    version=p.version,
                    request=p.request,
                    detail=(
                        f"{p.version} is exploitable but no advisory PYRE knows lists it "
                        + (
                            "(older than the affected range)."
                            if below
                            else "(a release after the fix)."
                        )
                        + " Report it privately to the vendor first."
                    ),
                )
            )
        elif (
            p.outcome is ExploitOutcome.MISS
            and p.advisory == "affected"
            and p.version not in hit_versions
            and p.version not in weak_done
        ):
            weak_done.add(p.version)
            out.append(
                SweepFinding(
                    kind="weak_miss",
                    version=p.version,
                    request="all",
                    detail=f"The advisory lists {p.version}, but none of PYRE's requests worked "
                    "against it. Weak evidence only: another request may.",
                )
            )
    return out


def summarize(result: SweepResult) -> str:
    missed = result.advisory_missed
    if missed:
        vs = ", ".join(sorted({f.version for f in missed}, key=_vkey))
        return (
            f"The lab exploited {vs}, which no advisory PYRE knows lists. That is a new finding: "
            "confirm it, then report it privately to the vendor."
        )
    known = [f for f in result.findings if f.kind == "known_related"]
    hits = sorted(
        {p.version for p in result.points if p.outcome is ExploitOutcome.HIT},
        key=_vkey,
    )
    if known:
        rel = ", ".join(sorted({f.version for f in known}))
        return (
            f"The lab agrees with the advisories. Exploitable: {', '.join(hits)}. {rel} is outside "
            f"{result.cve_id}'s own range: the sweep confirms the incomplete fix that a "
            "related CVE lists."
        )
    if hits:
        return f"The lab agrees with the advisory. Exploitable: {', '.join(hits)}."
    return "Nothing was exploitable with PYRE's requests, so the sweep says nothing either way."
