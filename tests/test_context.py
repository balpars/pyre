"""Context Gatherer — with real recorded OSV/NVD responses, no network."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import context, net
from pyre.context import VersionRange

REC = Path(__file__).parent / "recordings" / "http"


@pytest.fixture
def fetcher() -> net.RecordedFetcher:
    return net.RecordedFetcher(REC)


def test_41773_single_version_and_incomplete_fix(fetcher: net.RecordedFetcher) -> None:
    ctx = context.gather("cve-2021-41773", fetcher)
    assert ctx.cve_id == "CVE-2021-41773"
    assert ctx.primary_product == "apache:http_server"
    assert [r.describe() for r in ctx.ranges_for("apache:http_server")] == [
        "apache:http_server ==2.4.49"
    ]
    assert ctx.vuln_classes[0] == "path_traversal" and "rce" in ctx.vuln_classes
    # The incomplete-fix info appears in 42013's description, not in 41773's.
    rel = {r.cve_id: r for r in ctx.related}
    assert rel["CVE-2021-42013"].relation == "incomplete_fix_of"
    assert any(a.exact == "2.4.50" for a in rel["CVE-2021-42013"].affected)
    assert any("require all denied" in m for m in ctx.mitigations)
    assert any("CGI" in m for m in ctx.mitigations)


def test_platform_cpes_are_not_products(fetcher: net.RecordedFetcher) -> None:
    ctx = context.gather("CVE-2021-41773", fetcher)
    assert not any(p.startswith("fedoraproject:") for p in ctx.products)


def test_3120_range_fixed_version_and_missing_osv(fetcher: net.RecordedFetcher) -> None:
    ctx = context.gather("CVE-2014-3120", fetcher)
    assert ctx.sources["osv"].status == "not_found"
    assert ctx.sources["nvd"].status == "ok"
    assert ctx.fixed_versions["elastic:elasticsearch"] == ["1.2.0"]
    rng = ctx.ranges_for("elastic:elasticsearch")[0]
    assert rng.contains("1.1.1") is True
    assert rng.contains("1.2.0") is False
    # CWE-284 is generic; the class comes from the description.
    assert ctx.vuln_classes[0] == "rce"


def test_44228_multiple_ranges_and_related_incomplete_fix(fetcher: net.RecordedFetcher) -> None:
    ctx = context.gather("CVE-2021-44228", fetcher)
    assert ctx.primary_product == "apache:log4j"
    assert ctx.fixed_versions["apache:log4j"] == ["2.3.1", "2.12.2", "2.15.0"]
    covering = [r for r in ctx.ranges_for("apache:log4j") if r.contains("2.14.1")]
    assert covering, "2.14.1 should be in the affected range"
    assert not any(r.contains("2.15.0") for r in ctx.ranges_for("apache:log4j"))
    rel = {r.cve_id: r for r in ctx.related}
    assert rel["CVE-2021-45046"].relation == "incomplete_fix_of"


def test_source_error_is_recorded_not_raised(tmp_path: Path) -> None:
    ctx = context.gather("CVE-2021-41773", net.RecordedFetcher(tmp_path))  # no recordings
    assert ctx.sources["nvd"].status == "error"
    assert ctx.sources["osv"].status == "error"
    assert ctx.affected == [] and ctx.related == []


def test_invalid_cve_rejected() -> None:
    with pytest.raises(ValueError):
        context.normalize_cve("../../etc/passwd")


@pytest.mark.parametrize(
    ("rng", "version", "expected"),
    [
        (VersionRange(product="p", source="nvd", start="2.0", end="2.3.1"), "2.3.1", False),
        (
            VersionRange(product="p", source="nvd", start="2.0", end="2.3.1", end_inclusive=True),
            "2.3.1",
            True,
        ),
        (VersionRange(product="p", source="nvd", start="2.0", start_inclusive=False), "2.0", False),
        (VersionRange(product="p", source="nvd", exact="2.0-beta9"), "2.0b9", True),
        (VersionRange(product="p", source="nvd", end="1.2.0"), "abc", None),
    ],
)
def test_range_boundaries(rng: VersionRange, version: str, expected: bool | None) -> None:
    assert rng.contains(version) is expected


def test_osv_events_last_affected_equal_to_introduced_is_exact() -> None:
    ranges, fixed = context.osv_ranges(
        {
            "affected": [
                {
                    "ranges": [
                        {
                            "type": "GIT",
                            "events": [],
                            "database_specific": {
                                "extracted_events": [
                                    {
                                        "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                                        "range": [
                                            {"introduced": "2.4.49"},
                                            {"last_affected": "2.4.49"},
                                        ],
                                    }
                                ]
                            },
                        }
                    ]
                }
            ]
        }
    )
    assert [r.describe() for r in ranges] == ["apache:http_server ==2.4.49"]
    assert fixed == {}


def test_cli_context_json(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from typer.testing import CliRunner

    from pyre.cli import app

    monkeypatch.setenv("PYRE_HTTP_RECORDINGS", str(REC))
    res = CliRunner().invoke(app, ["context", "CVE-2014-3120", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["fixed_versions"]["elastic:elasticsearch"] == ["1.2.0"]
    bad = CliRunner().invoke(app, ["context", "../etc", "--json"])
    assert bad.exit_code == 2


def test_ranges_from_the_github_advisory_when_nvd_and_osv_give_none() -> None:
    import json as _json

    osv_cve = {
        "id": "CVE-2099-0002",
        "aliases": ["GHSA-aaaa-bbbb-cccc"],
        "details": "arbitrary file read in a dev server",
        "affected": [{"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}],
    }
    ghsa = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "vite"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "6.2.0"}, {"fixed": "6.2.6"}]}
                ],
            }
        ],
    }

    class F:
        def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
            if url.endswith("/CVE-2099-0002") and "osv" in url:
                return _json.dumps(osv_cve)
            if url.endswith("/GHSA-aaaa-bbbb-cccc"):
                return _json.dumps(ghsa)
            raise net.FetchNotFound(url)

    ctx = context.gather("CVE-2099-0002", F())  # type: ignore[arg-type]
    assert ctx.products == ["npm:vite"]
    (r,) = ctx.ranges_for("npm:vite")
    assert (r.start, r.end) == ("6.2.0", "6.2.6") and ctx.fixed_versions["npm:vite"] == ["6.2.6"]
