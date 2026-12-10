"""Independent verification — matrix, cache key and the 'not defined' path."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import net, target_builder, verify
from pyre.models import ExploitOutcome as O
from pyre.verify import VariantResult

REC = Path(__file__).parent / "recordings" / "http"


def _r(variant: str, outcome: O) -> VariantResult:
    return VariantResult(variant=variant, outcome=outcome, expected=verify.EXPECTED[variant])


def test_expected_matrix_verifies() -> None:
    res = verify.judge(
        "CVE-X", [_r("vulnerable", O.HIT), _r("patched", O.MISS), _r("mitigated", O.MISS)]
    )
    assert res.verified


@pytest.mark.parametrize(
    ("results", "status"),
    [
        ([("vulnerable", O.MISS), ("patched", O.MISS)], "contradicted"),
        ([("vulnerable", O.HIT), ("patched", O.HIT)], "contradicted"),  # the patch does not work
        ([("vulnerable", O.HIT), ("patched", O.UNKNOWN)], "unverified"),
        ([("patched", O.MISS)], "unverified"),
    ],
)
def test_matrix_violations(results: list[tuple[str, O]], status: str) -> None:
    res = verify.judge("CVE-X", [_r(v, o) for v, o in results])
    assert res.status == status and not res.verified


def test_unset_verifier_runs_nothing() -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    tp.entry.verifier.status = "unset"  # the catalog defines one; test the unset path
    called: list[str] = []

    def run_variant(_tp: target_builder.TargetPlan, v: str) -> tuple[O, str]:
        called.append(v)
        return O.HIT, "r"

    res = verify.verify(tp, run_variant)
    assert res.status == "unverified" and "no verifier defined" in res.reason
    assert called == []


def test_defined_verifier_runs_each_variant_on_fresh_target() -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    outcomes = {"vulnerable": O.HIT, "patched": O.MISS, "mitigated": O.MISS}
    called: list[str] = []

    def run_variant(_tp: target_builder.TargetPlan, v: str) -> tuple[O, str]:
        called.append(v)
        return outcomes[v], f"run-{v}"

    res = verify.verify(tp, run_variant, digests={"vulhub/httpd:2.4.49": "sha256:a"})
    assert called == ["vulnerable", "patched", "mitigated"]
    assert res.verified and res.cache_key


def test_cache_key_changes_with_digest() -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    a = verify.cache_key(tp, {"img": "sha256:a"})
    b = verify.cache_key(tp, {"img": "sha256:b"})
    assert a != b and a == verify.cache_key(tp, {"img": "sha256:a"})
