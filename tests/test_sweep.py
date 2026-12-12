"""Version sweep: the lab against the advisory, version by version."""

from __future__ import annotations

from test_setup_check import _apache

from pyre import sweep, target_builder
from pyre.context import VersionRange
from pyre.lab import sweep_run
from pyre.models import ExploitOutcome
from pyre.target_builder import TargetPlan
from pyre.target_select import TargetChoice

HTTPD = [
    "2.4.43",
    "2.4.46",
    "2.4.47",
    "2.4.48",
    "2.4.49",
    "2.4.50",
    "2.4.51",
    "2.4.52",
    "2.4.53",
    "2.4",
]
OWN = [VersionRange(product="apache:http_server", source="nvd", exact="2.4.49")]


def test_versions_cover_the_ranges_and_their_neighbours() -> None:
    related = sweep.related_ranges(_apache(), "apache:http_server")
    assert list(related) == ["CVE-2021-42013"]
    got = sweep.pick_versions(HTTPD, OWN, related, around=2)
    assert got == ["2.4.47", "2.4.48", "2.4.49", "2.4.50", "2.4.51", "2.4.52"]


def test_a_long_range_keeps_its_edges() -> None:
    vers = [f"1.0.{i}" for i in range(40)]
    rng = [VersionRange(product="p", source="nvd", start="1.0.5", end="1.0.30")]
    got = sweep.pick_versions(vers, rng, {}, around=2, cap=12)
    assert len(got) == 12
    assert got[:3] == ["1.0.3", "1.0.4", "1.0.5"] and got[-3:] == ["1.0.29", "1.0.30", "1.0.31"]


def test_advisory_says() -> None:
    related = sweep.related_ranges(_apache(), "apache:http_server")
    assert sweep.advisory_says("2.4.49", OWN, related) == "affected"
    assert sweep.advisory_says("2.4.50", OWN, related) == "related:CVE-2021-42013"
    assert sweep.advisory_says("2.4.51", OWN, related) == "not listed"


def _plan() -> TargetPlan:
    from pyre.catalog.vulhub import VulhubEnv

    env = VulhubEnv(
        path="httpd/CVE-2021-41773",
        commit="abc",
        files={"Dockerfile": "FROM vulhub/httpd:2.4.49\nRUN sed -i s/a/b/ conf\n"},
        compose={"services": {"apache": {"build": "."}}},
        base_images=["vulhub/httpd:2.4.49"],
    )
    return TargetPlan(
        cve_id="CVE-2021-41773",
        status="ready",
        choice=TargetChoice(cve_id="CVE-2021-41773", product="apache:http_server", status="ok"),
        entry=target_builder.load_catalog_entry("CVE-2021-41773"),
        env=env,
        variants={"vulnerable": "vulhub/httpd:2.4.49", "patched": "httpd:2.4.51"},
    )


def _lab(hits: set[tuple[str, str]], seen: list[TargetPlan]) -> sweep_run.RunPoint:
    """A fake lab: HIT where (version, request path marker) is in `hits`."""

    def run_point(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        seen.append(tp)
        version = tp.variants["vulnerable"].rsplit(":", 1)[1]
        assert tp.entry is not None
        path = tp.entry.verifier.requests[0]["path"]
        which = "double" if "%%32%65" in path else "cgi" if path.startswith("/cgi-bin/") else "main"
        return (ExploitOutcome.HIT if (version, which) in hits else ExploitOutcome.MISS), "r"

    return run_point


def test_the_sweep_rediscovers_cve_2021_42013() -> None:
    # The real history: 2.4.49 falls to both requests, 2.4.50 only to the double encoding.
    hits = {("2.4.49", "main"), ("2.4.49", "double"), ("2.4.50", "double")}
    seen: list[TargetPlan] = []
    r = sweep_run.run(_apache(), _plan(), HTTPD, _lab(hits, seen))
    assert r.requests == ["verifier", "double-dot-encoding", "cgi-bin-base"]
    assert r.versions == ["2.4.47", "2.4.48", "2.4.49", "2.4.50", "2.4.51", "2.4.52"]
    assert len(r.points) == 18
    [known] = [f for f in r.findings if f.kind == "known_related"]
    assert known.version == "2.4.50" and known.request == "double-dot-encoding"
    assert r.advisory_missed == []
    assert not [f for f in r.findings if f.kind == "weak_miss"]  # cgi-bin missed, others hit
    assert "confirms the incomplete fix" in r.summary
    # each point: the Vulhub configuration kept, only the version changed
    env = seen[0].env
    assert env is not None and env.files["Dockerfile"].startswith("FROM httpd:2.4.47\nRUN sed")
    assert seen[0].variants == {"vulnerable": "httpd:2.4.47"}


def test_an_exploitable_fixed_release_is_a_new_finding() -> None:
    hits = {("2.4.49", "main"), ("2.4.51", "double")}
    r = sweep_run.run(_apache(), _plan(), HTTPD, _lab(hits, []))
    [f] = r.advisory_missed
    assert f.kind == "fix_incomplete" and f.version == "2.4.51"
    assert "report it privately" in r.summary


def test_an_older_exploitable_release_means_the_range_is_too_narrow() -> None:
    hits = {("2.4.48", "main"), ("2.4.49", "main")}
    r = sweep_run.run(_apache(), _plan(), HTTPD, _lab(hits, []))
    [f] = r.advisory_missed
    assert f.kind == "range_too_narrow" and f.version == "2.4.48"


def test_a_miss_on_an_affected_version_is_only_weak_evidence() -> None:
    r = sweep_run.run(_apache(), _plan(), HTTPD, _lab(set(), []))
    weak = [f for f in r.findings if f.kind == "weak_miss"]
    assert [(f.version, f.request) for f in weak] == [("2.4.49", "all")]  # one per version
    assert r.advisory_missed == []
    assert "says nothing either way" in r.summary


def test_an_image_only_environment_keeps_its_compose_at_another_release() -> None:
    from pyre import target_builder, target_select
    from pyre.catalog.vulhub import VulhubEnv
    from pyre.lab import sweep_run

    compose = {"services": {"flink": {"image": "vulhub/flink:1.11.2", "command": "jobmanager"}}}
    tp = target_builder.TargetPlan(
        cve_id="CVE-2020-17519",
        status="ready",
        choice=target_select.TargetChoice(cve_id="CVE-2020-17519", status="ok"),
        entry=target_builder.CatalogEntry(service="flink", port=8081),
        env=VulhubEnv(path="flink/CVE-2020-17519", commit="c", compose=compose),
        variants={"vulnerable": "vulhub/flink:1.11.2"},
    )
    vp = sweep_run.version_plan(tp, "flink:1.11.3")
    assert vp.env is not None
    assert vp.env.compose["services"]["flink"] == {"image": "flink:1.11.3", "command": "jobmanager"}
    assert compose["services"]["flink"]["image"] == "vulhub/flink:1.11.2"  # the plan is not changed
    assert vp.variants == {"vulnerable": "flink:1.11.3"}
