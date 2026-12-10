"""Coverage check: classification on the three axes and the unlock ranking (pure, no network)."""

from __future__ import annotations

from pyre import coverage
from pyre.coverage import CveFacts, EnvFacts


def _env(path: str = "app/CVE-1", services: dict | None = None, **kw: object) -> EnvFacts:
    compose = {"services": services or {"web": {"image": "app:1", "ports": ["8080:8080"]}}}
    return EnvFacts(path=path, compose=compose, **kw)  # type: ignore[arg-type]


def test_proof_prefers_the_strongest_effect() -> None:
    proof, why = coverage.classify_proof(
        ["CWE-22"], "Path traversal allows remote code execution if CGI is enabled."
    )
    assert proof == "command_exec"
    assert "remote code execution" in why


def test_proof_from_cwe_and_wording() -> None:
    assert coverage.classify_proof(["CWE-611"], "")[0] == "file_read"
    assert coverage.classify_proof([], "allows SQL injection via the id parameter")[0] == (
        "data_read"
    )
    assert coverage.classify_proof(["CWE-918"], "")[0] == "callback"
    assert coverage.classify_proof(["CWE-79"], "")[0] == "victim_browser"
    assert coverage.classify_proof(["NVD-CWE-Other"], "something odd")[0] == "unknown"
    assert coverage.classify_proof([], "can use crafted JSON data to run arbitrary Java code")[
        0
    ] == ("command_exec")


def test_transport_from_wording_or_ports() -> None:
    env = _env()
    assert coverage.classify_transport(env.compose, "crafted HTTP request")[0] == "http"
    assert coverage.classify_transport(env.compose, "via a crafted OpenWire command")[0] == (
        "other_protocol"
    )
    redis = {"services": {"redis": {"image": "redis:5", "ports": ["6379:6379"]}}}
    assert coverage.classify_transport(redis, "")[0] == "other_protocol"


def test_jndi_needs_an_attacker_server() -> None:
    text = "An attacker who can control log messages can execute arbitrary code loaded from "
    text += "LDAP servers when message lookup substitution is enabled (JNDI)."
    assert coverage.classify_transport(_env().compose, text)[0] == "attacker_server"


def test_build_classes() -> None:
    assert coverage.classify_build(_env())[0] == "single_service"
    multi = _env(
        services={"web": {"image": "app:1", "ports": ["80:80"]}, "db": {"image": "mysql:5"}}
    )
    build, why = coverage.classify_build(multi)
    assert build == "multi_service" and "db" in why
    row = coverage.classify_env(CveFacts(cve_id="CVE-1", cwes=["CWE-78"]), multi)
    assert row.status == "ready"  # multi-service targets are built (2026-12-04)
    mounts = _env(services={"web": {"image": "a", "ports": ["80:80"], "volumes": ["./www:/w"]}})
    assert coverage.classify_build(mounts) == ("needs_skipped_files", "www")
    priv = _env(services={"web": {"image": "app:1", "ports": ["80:80"], "privileged": True}})
    assert coverage.classify_build(priv)[0] == "refused"
    jar = _env(missing_build_files=["app.jar"])
    assert coverage.classify_build(jar)[0] == "needs_skipped_files"


def test_rows_status_and_missing() -> None:
    ready = coverage.classify_env(CveFacts(cve_id="CVE-1", cwes=["CWE-78"]), _env())
    assert ready.status == "ready" and ready.missing == []
    sqli = coverage.classify_env(CveFacts(cve_id="CVE-2", cwes=["CWE-89"]), _env())
    assert sqli.status == "ready"  # data canaries are built (2026-12-05)
    ssrf = coverage.classify_env(CveFacts(cve_id="CVE-5", cwes=["CWE-918"]), _env())
    assert ssrf.status == "blocked" and ssrf.missing == ["proof:callback"]
    xss = coverage.classify_env(CveFacts(cve_id="CVE-3", cwes=["CWE-79"]), _env())
    assert xss.status == "blocked" and xss.missing == ["proof:victim_browser"]
    odd = coverage.classify_env(CveFacts(cve_id="CVE-4"), _env())
    assert odd.status == "unclassified"


def test_report_ranks_pieces_by_what_they_alone_unlock() -> None:
    envs = {
        "a/1": _env("a/1"),
        "a/2": _env("a/2"),
        "a/3": _env("a/3"),
        "b/1": _env("b/1", missing_build_files=["app.jar"]),
    }
    cves = {
        "CVE-A": CveFacts(cve_id="CVE-A", cwes=["CWE-918"]),
        "CVE-B": CveFacts(cve_id="CVE-B", cwes=["CWE-918"]),
        "CVE-C": CveFacts(cve_id="CVE-C", cwes=["CWE-78"]),
        "CVE-D": CveFacts(cve_id="CVE-D", cwes=["CWE-918"]),
        "CVE-E": CveFacts(cve_id="CVE-E", found=False),
    }
    index = {
        "CVE-A": ["a/1"],
        "CVE-B": ["a/2"],
        "CVE-C": ["a/3"],
        "CVE-D": ["b/1"],
        "CVE-E": ["a/1"],
    }
    report = coverage.build_report("vulhub@test", cves, envs, index)
    assert [r.cve_id for r in report.rows] == ["CVE-A", "CVE-B", "CVE-C", "CVE-D"]
    assert report.skipped == ["CVE-E: no NVD record"]
    top = report.unlocks[0]
    assert (top.piece, top.alone, top.involved) == ("proof:callback", 2, 3)
    files = next(u for u in report.unlocks if u.piece == "build:needs_skipped_files")
    assert (files.alone, files.involved) == (0, 1)
    md = coverage.to_markdown(report)
    assert "| `proof:callback` | 2 | 3 |" in md
    assert "**4 CVEs classified** (1 skipped)" in md


def test_best_environment_wins_for_a_cve_with_several() -> None:
    envs = {
        "x/multi": _env("x/multi", missing_build_files=["app.jar"]),
        "x/single": _env("x/single"),
    }
    report = coverage.build_report(
        "t",
        {"CVE-X": CveFacts(cve_id="CVE-X", cwes=["CWE-78"])},
        envs,
        {"CVE-X": ["x/multi", "x/single"]},
    )
    assert report.rows[0].env == "x/single" and report.rows[0].status == "ready"
