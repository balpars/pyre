"""Bypass probe: variations, the rule set, the model's proposals, targets and findings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pyre import bypass, context, net, target_builder
from pyre.bypass import BypassResult, Candidate, Probe, Target
from pyre.context import CveContext, VersionRange
from pyre.judge import JudgeConfig
from pyre.lab import bypass_run
from pyre.models import ExploitOutcome

REC = Path(__file__).parent / "recordings" / "http"
TRAVERSAL = [{"method": "GET", "path": "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e{canary}"}]


def _paths(cands: list[Candidate]) -> dict[str, str]:
    return {c.name: c.requests[0]["path"] for c in cands}


def test_mechanical_respells_every_traversal_unit() -> None:
    got = _paths(bypass.mechanical(TRAVERSAL))
    # The shape of CVE-2021-42013 (the bypass of 41773's incomplete fix) comes out mechanically.
    assert got["dots-nibble-encoded"] == "/icons/.%%32%65/.%%32%65/.%%32%65/.%%32%65{canary}"
    assert got["dots-plain"] == "/icons/../../../..{canary}"
    assert got["slash-semicolon"] == "/icons/.%2e;/%2e%2e;/%2e%2e;/%2e%2e{canary}"
    assert "{canary}/" in got["file-trailing-slash"]
    assert len(got) <= bypass.MAX_MECHANICAL
    # nothing equal to the base or to a path already tried
    again = bypass.mechanical(TRAVERSAL, taken=[got["dots-plain"]])
    assert "dots-plain" not in _paths(again)


def test_mechanical_query_tricks_without_a_traversal() -> None:
    got = _paths(bypass.mechanical([{"method": "GET", "path": "/@fs{canary}?import&raw??"}]))
    assert not any(n.startswith(("dots-", "slash-encoded")) for n in got)
    assert got["query-double-mark"] == "/@fs{canary}??import&raw??"
    assert got["query-encoded-mark"] == "/@fs{canary}%3fimport&raw??"
    assert got["slash-before-file"] == "/@fs/{canary}?import&raw??"


def test_a_hand_encoded_canary_path_still_counts_as_the_canary() -> None:
    flink = "/jobmanager/logs/..%252f..%252fpyre-canary%252fcanary.txt"
    assert bypass.reads_only_canary(flink)
    assert not bypass.reads_only_canary("/jobmanager/logs/..%252f..%252fetc%252fpasswd")
    got = _paths(bypass.mechanical([{"method": "GET", "path": flink}]))
    assert got["dots-encoded"].startswith("/jobmanager/logs/%2e%2e%252f")


@pytest.mark.parametrize(
    ("req", "why"),
    [
        ({"method": "POST", "path": "/x{canary}"}, "method"),
        ({"method": "GET", "path": "/../../etc/passwd"}, "canary"),
        ({"method": "GET", "path": "x{canary}"}, "start with /"),
        ({"method": "GET", "path": "/a b{canary}"}, "whitespace"),
        ({"method": "GET", "path": "/{canary}", "headers": {"X\r\nY": "1"}}, "header"),
    ],
)
def test_the_rule_set_refuses(req: dict[str, Any], why: str) -> None:
    assert why in (bypass.check_request(req, {"method": "GET"}) or "")


class _Model:
    mode = "live"
    replayed = False

    def __init__(self, answer: dict[str, Any]) -> None:
        self.answer = answer
        self.calls = 0

    def complete(self, cfg: Any, system: str, user: str, schema: Any) -> dict[str, Any]:
        self.calls += 1
        assert "{canary}" in system and "Already tried" in user
        return self.answer


def _ctx() -> CveContext:
    return CveContext.model_validate(
        {"cve_id": "CVE-2099-0001", "summary": "path traversal", "products": ["a:b"]}
    )


LOCAL = JudgeConfig(name="local", base_url="http://127.0.0.1:11434/v1", model="qwen3:14b")


def test_model_proposals_are_checked_against_the_same_rules() -> None:
    tried = bypass.from_catalog(TRAVERSAL, [])
    answer = {
        "variations": [
            {
                "name": "Mixed Case",
                "path": "/icons/.%2E/%2e%2E{canary}",
                "headers": [],
                "why": "case",
            },
            {"name": "passwd", "path": "/icons/../../etc/passwd", "headers": [], "why": "x"},
            {"name": "twice", "path": "/{canary}{canary}", "headers": [], "why": "x"},
            {"name": "same", "path": TRAVERSAL[0]["path"], "headers": [], "why": "x"},
            {
                "name": "hdr",
                "path": "/icons/%2e%2e/%2e%2e{canary}",
                "headers": [{"name": "X-Original-URL", "value": "/x"}],
                "why": "y",
            },
        ]
    }
    found, report = bypass.propose(_ctx(), TRAVERSAL, tried, LOCAL, _Model(answer))  # type: ignore[arg-type]
    assert [c.name for c in found] == ["model-mixed-case", "model-hdr"]
    assert all(c.source == "model" and c.requests[0]["method"] == "GET" for c in found)
    assert found[1].requests[0]["headers"] == {"X-Original-URL": "/x"}
    assert sorted(d.split(":")[0] for d in report.dropped) == [
        "model-passwd",
        "model-same",
        "model-twice",
    ]


def test_a_cloud_model_needs_consent() -> None:
    cloud = JudgeConfig(name="c", base_url="https://api.example.com/v1", model="m")
    model = _Model({"variations": []})
    found, report = bypass.propose(_ctx(), TRAVERSAL, [], cloud, model, consent=set())  # type: ignore[arg-type]
    assert found == [] and "consent" in (report.error or "") and model.calls == 0


def test_fixed_versions_one_per_range_and_the_newest() -> None:
    own = [
        VersionRange(product="g", source="nvd", start="8.1.0", end="8.1.8"),
        VersionRange(product="g", source="nvd", start="8.2.0", end="8.2.7"),
        VersionRange(product="g", source="nvd", exact="8.3.0"),
    ]
    available = ["8.1.7", "8.1.8", "8.2.6", "8.2.7", "8.3.0", "8.3.1", "8.3.2", "9.0.0", "9.0"]
    assert bypass.fixed_versions(available, own) == [
        ("8.1.8", "fixed"),
        ("8.2.7", "fixed"),
        ("8.3.1", "fixed"),
        ("9.0.0", "newest"),
    ]


def test_findings_tell_new_from_rediscovered() -> None:
    targets = [
        Target(kind="vulnerable", version="2.4.49", image="a"),
        Target(kind="fixed", version="2.4.50", image="b", advisory="related:CVE-2021-42013"),
        Target(kind="fixed", version="2.4.51", image="c", advisory="not listed"),
        Target(kind="mitigated", version="2.4.49", image="a", advisory="mitigated"),
    ]
    hit, miss = ExploitOutcome.HIT, ExploitOutcome.MISS
    result = BypassResult(
        cve_id="CVE-1",
        product="p",
        candidates=[],
        targets=targets,
        probes=[
            Probe(candidate="n", target="fixed 2.4.50", outcome=hit),
            Probe(candidate="n", target="fixed 2.4.51", outcome=miss),
            Probe(candidate="q", target="mitigated 2.4.49", outcome=hit),
        ],
    )
    kinds = {(f.kind, f.target) for f in bypass.judge(result)}
    assert kinds == {("known_related", "fixed 2.4.50"), ("mitigation_bypass", "mitigated 2.4.49")}


def test_probe_screens_then_tries_survivors_past_the_fix() -> None:
    fetcher = net.RecordedFetcher(REC)
    ctx = context.gather("CVE-2021-41773", fetcher)
    tp = target_builder.plan(ctx.cve_id, fetcher, ctx=ctx)
    assert tp.entry is not None
    ver = tp.entry.verifier.model_copy(update={"variants": []})  # the benchmark: no hints
    tp = tp.model_copy(update={"entry": tp.entry.model_copy(update={"verifier": ver})})
    calls: list[tuple[str, str, str]] = []

    def run_variant(plan: target_builder.TargetPlan, variant: str) -> tuple[ExploitOutcome, str]:
        assert plan.entry is not None
        path = plan.entry.verifier.requests[0]["path"]
        image = plan.variants[variant]
        calls.append((image, variant, path))
        works = "%%32%65" in path or (image.endswith("2.4.49") and "{canary}" in path)
        if image.endswith(("2.4.51", "2.4.62")):
            works = False
        if variant == "mitigated":
            works = False
        return (ExploitOutcome.HIT if works else ExploitOutcome.MISS), f"r{len(calls)}"

    available = ["2.4.48", "2.4.49", "2.4.50", "2.4.51", "2.4.62"]
    res = bypass_run.run(ctx, tp, available, run_variant)
    labels = [t.label for t in res.targets]
    assert labels[0] == "vulnerable 2.4.49" and "mitigated 2.4.49" in labels
    assert {"fixed 2.4.50", "newest 2.4.62"} <= set(labels)
    # every candidate screened once on the vulnerable build
    assert len(res.screened) == len(res.candidates)
    # only survivors were probed further
    assert {p.candidate for p in res.probes} <= set(res.alive)
    found = {(f.kind, f.candidate, f.target) for f in res.findings}
    assert ("known_related", "dots-nibble-encoded", "fixed 2.4.50") in found
    assert not res.new_findings and "already lists" in res.summary


def test_a_page_that_shows_the_canary_itself_gets_route_and_header_tricks() -> None:
    hdr = {"x-middleware-subrequest": "middleware:middleware:middleware"}
    base = [{"method": "GET", "path": "/protected", "headers": hdr}]
    got = {c.name: c.requests[0] for c in bypass.mechanical(base)}
    assert got["route-upper-case"]["path"] == "/PROTECTED"
    assert got["route-encoded-letter"]["path"] == "/%70rotected"
    assert got["route-dot-segment"]["path"] == "/./protected"
    assert got["header-repeat-1"]["headers"] == {"x-middleware-subrequest": "middleware"}
    assert "X-MIDDLEWARE-SUBREQUEST" in got["header-upper-name"]["headers"]
    # Another page is never a variation of this one.
    assert bypass.check_request({"method": "GET", "path": "/admin"}, base[0])
    assert bypass.check_request({"method": "GET", "path": "/PROTECTED/"}, base[0]) is None


def test_a_target_where_every_run_failed_is_never_called_safe() -> None:
    targets = [
        Target(kind="vulnerable", version="1.0", image="a"),
        Target(kind="fixed", version="1.1", image="b", advisory="not listed"),
    ]
    result = BypassResult(
        cve_id="CVE-1",
        product="p",
        candidates=[],
        targets=targets,
        screened=[Probe(candidate="v", target="vulnerable 1.0", outcome=ExploitOutcome.HIT)],
        probes=[Probe(candidate="v", target="fixed 1.1", error="target container not found")],
    )
    text = bypass.summarize(result)
    assert "none got past" not in text and "Could not test fixed 1.1" in text


def test_a_fixed_release_the_plain_request_breaks_is_a_range_gap_not_a_bypass() -> None:
    # NVD lists Grafana 8.0.0's betas for CVE-2021-43798 but not 8.0.0, which is vulnerable.
    targets = [
        Target(kind="vulnerable", version="8.2.6", image="a"),
        Target(kind="fixed", version="8.0.0", image="b", advisory="not listed"),
        Target(kind="fixed", version="8.0.7", image="c", advisory="not listed"),
    ]
    hit, miss = ExploitOutcome.HIT, ExploitOutcome.MISS
    result = BypassResult(
        cve_id="CVE-1",
        product="p",
        candidates=[],
        targets=targets,
        screened=[
            Probe(candidate=c, target="vulnerable 8.2.6", outcome=hit) for c in ("verifier", "x")
        ],
        probes=[
            Probe(candidate="verifier", target="fixed 8.0.0", outcome=hit),
            Probe(candidate="x", target="fixed 8.0.0", outcome=hit),
            Probe(candidate="verifier", target="fixed 8.0.7", outcome=miss),
            Probe(candidate="x", target="fixed 8.0.7", outcome=miss),
        ],
    )
    result.findings = bypass.judge(result)
    assert [(f.kind, f.target) for f in result.findings] == [("range_too_narrow", "fixed 8.0.0")]
    assert not result.new_findings
    assert "not a bypass" in bypass.summarize(result)
