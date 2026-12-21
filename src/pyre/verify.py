"""Independent verification — proof by a second path that the target really is vulnerable.

The verifier (`verifier` in the CVE catalog) is PYRE's own request, not a PoC.
Spec §4.8: for each variant it runs on a SEPARATE and FRESH target, goes through
the detonation pipeline and is judged by the EXPLOIT CHECK (target-side
telemetry); the response text is not looked at.

Expected result matrix:
    vulnerable → HIT     patched → MISS     mitigated → MISS
Any result outside the matrix makes the target "unverified" (→ INCONCLUSIVE).

While a catalog entry has no verifier (`verifier: {status: unset}`), no request is sent and
the result is `unverified`. This module defines the matrix, the cache and the result model;
`lab/verify_run.py` runs the requests.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, Field

from .errors import PyreError
from .models import ExploitOutcome
from .target_builder import TargetPlan

EXPECTED: dict[str, ExploitOutcome] = {
    "vulnerable": ExploitOutcome.HIT,
    "patched": ExploitOutcome.MISS,
    "mitigated": ExploitOutcome.MISS,
}


class VariantResult(BaseModel):
    variant: str
    outcome: ExploitOutcome
    expected: ExploitOutcome
    run_id: str | None = None

    @property
    def as_expected(self) -> bool:
        return self.outcome is self.expected


class VerificationResult(BaseModel):
    cve_id: str
    status: Literal["verified", "unverified", "contradicted"]
    reason: str
    cache_key: str | None = None
    variants: list[VariantResult] = Field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.status == "verified"


def cache_key(tp: TargetPlan, digests: dict[str, str]) -> str:
    """(image digests, TargetSpec contents) — verification is refreshed when either changes."""
    entry = tp.entry.model_dump(mode="json") if tp.entry else None
    if entry is not None and entry.get("first_boot") is None:
        entry.pop("first_boot", None)  # targets without one keep the keys they always had
    payload = {
        "cve": tp.cve_id,
        "variants": tp.variants,
        "config": tp.config_source,
        "entry": entry,
        "digests": dict(sorted(digests.items())),
        "sample": _sample_digest(tp),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:24]


def _sample_digest(tp: TargetPlan) -> str:
    """A corpus-sample verifier's code is part of the key: new code, new verification."""
    name = tp.entry.verifier.sample if tp.entry else ""
    if not name:
        return ""
    from . import corpus  # the corpus loader is only needed for sample verifiers

    try:
        files = corpus.get_sample(tp.cve_id, name).files()
    except PyreError:
        return "missing"
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def judge(cve_id: str, results: list[VariantResult], key: str | None = None) -> VerificationResult:
    """Evaluate the result matrix (pure)."""
    by = {r.variant: r for r in results}
    vuln = by.get("vulnerable")
    if vuln is None:
        return VerificationResult(
            cve_id=cve_id,
            status="unverified",
            reason="vulnerable variant was not run",
            cache_key=key,
            variants=results,
        )
    if vuln.outcome is ExploitOutcome.UNKNOWN or any(
        r.outcome is ExploitOutcome.UNKNOWN for r in results
    ):
        return VerificationResult(
            cve_id=cve_id,
            status="unverified",
            reason="target sensors could not measure at least one variant (UNKNOWN)",
            cache_key=key,
            variants=results,
        )
    wrong = [r for r in results if not r.as_expected]
    if not wrong:
        ran = ", ".join(f"{r.variant}={r.outcome.value}" for r in results)
        return VerificationResult(
            cve_id=cve_id,
            status="verified",
            reason=f"results match the expected matrix ({ran})",
            cache_key=key,
            variants=results,
        )
    detail = "; ".join(
        f"{r.variant}: expected {r.expected.value}, got {r.outcome.value}" for r in wrong
    )
    return VerificationResult(
        cve_id=cve_id,
        status="contradicted",
        reason=f"results do not match the expected matrix: {detail}",
        cache_key=key,
        variants=results,
    )


RunVariant = Callable[[TargetPlan, str], tuple[ExploitOutcome, str]]


def verify(
    tp: TargetPlan, run_variant: RunVariant, *, digests: dict[str, str] | None = None
) -> VerificationResult:
    """Run the verifier against a fresh target for each variant and evaluate the matrix.

    `run_variant(plan, variant) -> (exploit outcome, run ID)` provides the
    detonation pipeline (DockerRunner). If no verifier is defined, NOTHING is
    run.
    """
    if tp.entry is None or tp.entry.verifier.status != "defined":
        return VerificationResult(
            cve_id=tp.cve_id,
            status="unverified",
            reason="no verifier defined (catalog/targets: verifier.status=unset)",
        )
    key = cache_key(tp, digests or {})
    results: list[VariantResult] = []
    for variant in ("vulnerable", "patched", "mitigated"):
        if variant not in tp.variants:
            continue
        outcome, run_id = run_variant(tp, variant)
        results.append(
            VariantResult(
                variant=variant, outcome=outcome, expected=EXPECTED[variant], run_id=run_id
            )
        )
    return judge(tp.cve_id, results, key)
