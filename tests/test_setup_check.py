"""Setup check: the user's own files → affected / mitigated / not affected, with the fix."""

from __future__ import annotations

import json

import pytest

from pyre import setup_check as sc
from pyre import target_builder
from pyre.context import CveContext, RelatedCve, VersionRange
from pyre.errors import InputError


class _Versions:
    def __init__(self, data: dict[str, list[str]]) -> None:
        self.data = data

    def versions(self, repo: str, flavor: str = "") -> list[str]:
        return self.data.get(repo, [])


HTTPD = _Versions({"library/httpd": ["2.4", "2.4.49", "2.4.50", "2.4.51", "2.4.52"]})
NEXT = _Versions({"npm:next": ["15.5.6", "15.5.7", "16.0.6", "16.0.7"]})


def _apache() -> CveContext:
    return CveContext.model_validate(
        {
            "cve_id": "CVE-2021-41773",
            "products": ["apache:http_server"],
            "affected": [VersionRange(product="apache:http_server", source="nvd", exact="2.4.49")],
            "related": [
                RelatedCve(
                    cve_id="CVE-2021-42013",
                    relation="incomplete_fix_of",
                    summary="",
                    affected=[
                        VersionRange(product="apache:http_server", source="nvd", exact="2.4.49"),
                        VersionRange(product="apache:http_server", source="nvd", exact="2.4.50"),
                    ],
                )
            ],
        }
    )


def _react() -> CveContext:
    return CveContext.model_validate(
        {
            "cve_id": "CVE-2025-55182",
            "products": ["facebook:react", "vercel:next.js"],
            "affected": [
                VersionRange(product="facebook:react", source="nvd", exact="19.2.0"),
                VersionRange(product="vercel:next.js", source="nvd", start="15.5.0", end="15.5.7"),
                VersionRange(product="vercel:next.js", source="nvd", start="16.0.0", end="16.0.7"),
            ],
        }
    )


def _check(ctx: CveContext, versions: _Versions, **files: str) -> sc.SetupReport:
    entry = target_builder.load_catalog_entry(ctx.cve_id)
    given = [sc.SetupFile(name=n.replace("__", "."), text=t) for n, t in files.items()]
    return sc.check(ctx, given, entry=entry, versions=versions)


DOCKERFILE = (
    "# app image\nARG HTTPD=2.4.49\nFROM httpd:${HTTPD}\nCOPY httpd.conf /usr/local/apache2/conf/\n"
)
CONF_OPEN = "ServerRoot /usr/local/apache2\n<Directory />\n    AllowOverride none\n    Require all granted\n</Directory>\n"
CONF_DEFAULT = "ServerRoot /usr/local/apache2\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\n"


def test_affected_apache_with_an_open_filesystem_root() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_OPEN)
    assert r.status == "affected"
    kinds = {f.kind: f for f in r.findings}
    assert kinds["affected_version"].where == "Dockerfile:3"  # ARG substituted into FROM
    assert kinds["mitigation_missing"].where == "httpd.conf"
    upgrade = next(a for a in r.advice if a.kind == "upgrade")
    assert "2.4.49 → 2.4.51" in upgrade.text and "`httpd:2.4.51`" in upgrade.text  # skips 2.4.50
    assert any(a.kind == "mitigate" and "Require all denied" in a.text for a in r.advice)


def test_default_config_mitigates_but_upgrade_is_still_advised() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_DEFAULT)
    assert r.status == "mitigated"
    present = next(f for f in r.findings if f.kind == "mitigation_present")
    assert present.where == "httpd.conf:2"
    assert any(a.kind == "upgrade" for a in r.advice)
    assert not any(a.kind == "mitigate" for a in r.advice)


def test_without_the_config_the_mitigation_is_not_checked() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE)
    assert r.status == "affected" and "not checked" in r.summary
    assert any(f.kind == "config_not_checked" for f in r.findings)


def test_the_incomplete_fix_version_is_still_affected() -> None:
    r = _check(_apache(), HTTPD, Dockerfile="FROM httpd:2.4.50-alpine\n")
    assert r.status == "affected"
    assert any(f.kind == "related_cve" and "CVE-2021-42013" in f.detail for f in r.findings)
    upgrade = next(a for a in r.advice if a.kind == "upgrade")
    assert "`httpd:2.4.51-alpine`" in upgrade.text  # the tag's suffix is kept


def test_fixed_and_floating_versions() -> None:
    assert _check(_apache(), HTTPD, Dockerfile="FROM httpd:2.4.51\n").status == "not_affected"
    r = _check(
        _apache(), HTTPD, **{"docker-compose__yml": "services:\n  web:\n    image: httpd:2.4\n"}
    )
    assert r.status == "unknown" and r.findings[0].kind == "not_pinned"
    assert r.findings[0].where == "docker-compose.yml:3"


def test_unrelated_files_say_what_to_upload() -> None:
    r = _check(_apache(), HTTPD, Dockerfile="FROM python:3.12\n")
    assert r.status == "unknown" and r.advice[0].kind == "upload"


def _lock(**versions: str) -> str:
    pkgs = {"": {"name": "app"}} | {
        f"node_modules/{n}": {"version": v} for n, v in versions.items()
    }
    return json.dumps({"lockfileVersion": 3, "packages": pkgs}, indent=2)


def test_nextjs_lockfile_is_the_truth() -> None:
    pkg = json.dumps({"dependencies": {"next": "^16.0.0", "react": "19.2.1"}}, indent=2)
    r = _check(_react(), NEXT, package__json=pkg, **{"package-lock__json": _lock(next="16.0.6")})
    assert r.status == "affected"
    [c] = r.components  # the range in package.json is dropped: the lockfile resolves it
    assert c.version == "16.0.6" and c.where.startswith("package-lock.json:")
    assert any("16.0.6 → 16.0.7" in a.text and "`next@16.0.7`" in a.text for a in r.advice)


def test_nextjs_range_without_a_lockfile_needs_pinning() -> None:
    pkg = json.dumps({"dependencies": {"next": "^16.0.0"}}, indent=2)
    r = _check(_react(), NEXT, package__json=pkg)
    assert r.status == "unknown" and any(a.kind == "pin" for a in r.advice)


def test_npm_install_in_a_dockerfile_and_rsc_runtimes() -> None:
    r = _check(
        _react(), NEXT, Dockerfile="FROM node:22\nRUN npm install next@15.5.7 react@19.2.1\n"
    )
    assert r.status == "not_affected"
    r = _check(
        _react(), NEXT, **{"package-lock__json": _lock(**{"react-server-dom-webpack": "19.2.0"})}
    )
    assert r.status == "affected" and r.components[0].product == "facebook:react"


@pytest.mark.parametrize("name", ["../etc/passwd", "a b", "", ".hidden"])
def test_bad_file_names_are_refused(name: str) -> None:
    with pytest.raises(InputError):
        sc.validate_files([sc.SetupFile(name=name, text="x")])


def test_too_many_or_too_big_files_are_refused() -> None:
    with pytest.raises(InputError, match="at most"):
        sc.validate_files([sc.SetupFile(name=f"f{i}", text="") for i in range(20)])
    with pytest.raises(InputError, match="larger"):
        sc.validate_files([sc.SetupFile(name="Dockerfile", text="x" * (sc.MAX_FILE_BYTES + 1))])


# ---------------------------------------------------------------- suggested edits


def test_edits_upgrade_the_arg_and_close_the_filesystem_root() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_OPEN)
    edits = {e.kind: e for e in r.edits}
    up = edits["upgrade"]
    assert up.file == "Dockerfile" and "ARG HTTPD=2.4.51" in up.new_text  # the ARG line, not FROM
    assert "-ARG HTTPD=2.4.49" in up.diff and "+ARG HTTPD=2.4.51" in up.diff
    mit = edits["mitigate"]
    assert mit.file == "httpd.conf"
    assert "Require all denied" in mit.new_text and "Require all granted" not in mit.new_text
    assert mit.new_text.startswith("ServerRoot /usr/local/apache2\n")  # the rest is kept
    assert "+    Require all denied" in mit.diff


def test_mitigation_edit_appends_the_block_when_it_is_missing() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf="Listen 80")
    mit = next(e for e in r.edits if e.kind == "mitigate")
    assert (
        mit.new_text
        == "Listen 80\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\n"
    )


def test_no_mitigation_edit_when_the_config_has_it() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_DEFAULT)
    assert [e.kind for e in r.edits] == ["upgrade"]


def test_upgrade_edit_keeps_the_tag_suffix_and_other_text() -> None:
    r = _check(_apache(), HTTPD, Dockerfile="FROM httpd:2.4.50-alpine AS web\nRUN true\n")
    [e] = r.edits
    assert e.new_text == "FROM httpd:2.4.51-alpine AS web\nRUN true\n"


def test_package_json_is_edited_but_the_lockfile_is_not() -> None:
    pkg = json.dumps({"dependencies": {"next": "15.5.6"}}, indent=2)
    r = _check(_react(), NEXT, package__json=pkg)
    [e] = r.edits
    assert e.file == "package.json" and '"next": "15.5.7"' in e.new_text
    r = _check(_react(), NEXT, **{"package-lock__json": _lock(next="16.0.6")})
    assert r.edits == []  # npm rewrites the lockfile; the advice names `next@16.0.7`


def test_status_label_names_the_source() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_OPEN)
    assert r.label == "Affected (per the advisory)" and "Not tested in the lab" in r.basis
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_DEFAULT)
    assert r.label == "Mitigated (per your configuration)"


CONF_UNDONE = CONF_DEFAULT + "Listen 80\n<Directory />\n    Require all granted\n</Directory>\n"


def test_a_later_block_that_grants_again_undoes_the_mitigation() -> None:
    r = _check(_apache(), HTTPD, Dockerfile=DOCKERFILE, httpd__conf=CONF_UNDONE)
    assert r.status == "affected"  # not "mitigated": httpd applies the last <Directory /> block
    [missing] = [f for f in r.findings if f.kind == "mitigation_missing"]
    assert missing.where == "httpd.conf:7" and "line 2" in missing.detail
    mit = next(e for e in r.edits if e.kind == "mitigate")
    assert "Require all granted" not in mit.new_text  # every <Directory /> block is closed
    assert mit.new_text.count("Require all denied") == 2 and "Listen 80" in mit.new_text
