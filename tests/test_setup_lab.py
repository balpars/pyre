"""Setup check level 2: the user's setup rebuilt in the lab, before and after each fix."""

from __future__ import annotations

from pathlib import Path

import pytest
from test_setup_check import CONF_OPEN, DOCKERFILE, HTTPD, NEXT, _apache, _lock, _react

from pyre import setup_check, target_builder
from pyre.lab import setup_lab as sl
from pyre.models import ExploitOutcome
from pyre.setup_check import SetupFile
from pyre.target_builder import TargetPlan
from pyre.target_select import TargetChoice

FILES = [
    SetupFile(name="Dockerfile", text=DOCKERFILE),
    SetupFile(name="httpd.conf", text=CONF_OPEN),
]


def _plan(cve: str) -> TargetPlan:
    return TargetPlan(
        cve_id=cve,
        status="ready",
        choice=TargetChoice(cve_id=cve, status="ok"),
        entry=target_builder.load_catalog_entry(cve),
        variants={"vulnerable": "vulhub/httpd:2.4.49"},
    )


def _run(outcomes: dict[str, ExploitOutcome], seen: list[TargetPlan]) -> sl.RunCase:
    def run_case(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        seen.append(tp)
        name = tp.config_source.removeprefix("setup:")
        return outcomes[name], f"run-{name}"

    return run_case


def test_three_cases_from_an_affected_apache_setup() -> None:
    seen: list[TargetPlan] = []
    outcomes = {
        "as_uploaded": ExploitOutcome.HIT,
        "mitigation": ExploitOutcome.MISS,
        "upgrade": ExploitOutcome.MISS,
    }
    r = sl.run(_apache(), _plan("CVE-2021-41773"), FILES, _run(outcomes, seen), versions=HTTPD)
    assert [c.name for c in r.cases] == ["as_uploaded", "mitigation", "upgrade"]
    assert [c.image for c in r.cases] == ["httpd:2.4.49", "httpd:2.4.49", "httpd:2.4.51"]
    assert r.component == "httpd 2.4.49 (Dockerfile:3)" and r.requests >= 1
    assert r.summary.startswith("Confirmed in the lab: your setup as uploaded is exploitable.")
    assert "mitigation edit, PYRE's exploit requests no longer work" in r.summary
    # the lab model: the user's version of the official image, the user's httpd.conf copied in
    first, mitigated, upgraded = (tp.env for tp in seen)
    assert first is not None and mitigated is not None and upgraded is not None
    assert first.files["Dockerfile"] == (
        "FROM httpd:2.4.49\nCOPY setup/httpd.conf /usr/local/apache2/conf/httpd.conf\n"
    )
    assert "Require all granted" in first.files["setup/httpd.conf"]
    assert "Require all denied" in mitigated.files["setup/httpd.conf"]
    assert upgraded.files["Dockerfile"].startswith("FROM httpd:2.4.51\n")
    assert all(tp.variants == {"vulnerable": tp.env.base_images[0]} for tp in seen if tp.env)
    # the file texts are never part of the result
    assert "Require" not in r.model_dump_json()


def test_the_users_own_mitigation_text_is_tested_and_can_fail() -> None:
    seen: list[TargetPlan] = []
    weak = CONF_OPEN.replace("AllowOverride none", "AllowOverride all")  # still granted
    outcomes = {
        "as_uploaded": ExploitOutcome.HIT,
        "mitigation": ExploitOutcome.HIT,
        "upgrade": ExploitOutcome.MISS,
    }
    r = sl.run(
        _apache(),
        _plan("CVE-2021-41773"),
        FILES,
        _run(outcomes, seen),
        versions=HTTPD,
        mitigation_text={"httpd.conf": weak, "evil.conf": "ignored"},
    )
    mit = next(c for c in r.cases if c.name == "mitigation")
    assert mit.edited and mit.config_files == ["httpd.conf"]
    assert seen[1].env is not None and "AllowOverride all" in seen[1].env.files["setup/httpd.conf"]
    assert "STILL exploitable" in r.summary


def test_a_miss_as_uploaded_is_not_called_safe() -> None:
    outcomes = dict.fromkeys(("as_uploaded", "mitigation", "upgrade"), ExploitOutcome.MISS)
    r = sl.run(_apache(), _plan("CVE-2021-41773"), FILES, _run(outcomes, []), versions=HTTPD)
    assert r.summary.startswith("Not reproduced") and "not proof it is safe" in r.summary


def test_a_build_error_is_a_result() -> None:
    from pyre.lab.network import LabError

    def boom(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        raise LabError("readiness: httpd did not start")

    r = sl.run(_apache(), _plan("CVE-2021-41773"), FILES, boom, versions=HTTPD)
    assert all(c.error and "did not start" in c.error for c in r.cases)
    assert "could not be tested" in r.summary


def test_nextjs_builds_the_recipe_at_the_users_version() -> None:
    files = [SetupFile(name="package-lock.json", text=_lock(next="16.0.6"))]
    tp = _plan("CVE-2025-55182")
    assert tp.entry is not None
    report = setup_check.check(_react(), files, entry=tp.entry, versions=NEXT)
    _, cases = sl.plan_cases(report, _react(), tp.entry, files)
    assert [(c.name, c.image) for c in cases] == [
        ("as_uploaded", "pyre-recipe/nextjs-app:16.0.6"),
        ("upgrade", "pyre-recipe/nextjs-app:16.0.7"),
    ]
    built = sl.case_plan(tp, cases[0])
    assert built.variant_by == "build_arg" and built.env is not None
    assert "Dockerfile" in built.env.files


def test_without_a_buildable_component_it_says_so() -> None:
    from pyre.errors import NotReadyError

    files = [SetupFile(name="Dockerfile", text="FROM python:3.12\n")]
    with pytest.raises(NotReadyError, match="nothing in the files pins"):
        sl.run(_apache(), _plan("CVE-2021-41773"), files, _run({}, []), versions=HTTPD)


def test_run_case_removes_the_work_dir_even_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pyre.lab.network import LabError

    monkeypatch.setattr(sl, "WORK_ROOT", tmp_path)
    (tmp_path / "older-run").mkdir()

    def rv(tp: TargetPlan, variant: str) -> tuple[ExploitOutcome, str]:
        (tmp_path / "this-run" / "target-vulnerable").mkdir(parents=True)
        raise LabError("build failed")

    run_case = sl.make_run_case(object(), tmp_path, run_variant=rv)  # type: ignore[arg-type]
    with pytest.raises(LabError):
        run_case(_plan("CVE-2021-41773"))
    assert [p.name for p in tmp_path.iterdir()] == ["older-run"]


def test_pyres_own_edit_posted_back_unchanged_is_not_the_users_edit() -> None:
    tp = _plan("CVE-2021-41773")
    assert tp.entry is not None
    report = setup_check.check(_apache(), FILES, entry=tp.entry, versions=HTTPD)
    edit = next(e for e in report.edits if e.kind == "mitigate")
    _, cases = sl.plan_cases(
        report, _apache(), tp.entry, FILES, mitigation_text={"httpd.conf": edit.new_text}
    )
    assert next(c for c in cases if c.name == "mitigation").edited is False


def test_stress_test_tries_every_working_variation_against_the_mitigation() -> None:
    # The mitigation stops PYRE's own requests but not the double-encoded dots
    # (the shape of CVE-2021-42013); everything else that broke the setup is stopped.
    seen: list[TargetPlan] = []

    def run_case(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        seen.append(tp)
        assert tp.entry is not None
        name = tp.config_source.removeprefix("setup:")
        path = str(tp.entry.verifier.requests[0].get("path"))
        if name == "upgrade":
            return ExploitOutcome.MISS, "u"
        if name == "as_uploaded":
            return (ExploitOutcome.HIT if "{canary}" in path else ExploitOutcome.MISS), "a"
        return (ExploitOutcome.HIT if "%%32%65" in path else ExploitOutcome.MISS), "m"

    entry = target_builder.load_catalog_entry("CVE-2021-41773")
    assert entry is not None
    ver = entry.verifier.model_copy(update={"variants": []})
    tp = _plan("CVE-2021-41773").model_copy(
        update={"entry": entry.model_copy(update={"verifier": ver})}
    )
    r = sl.run(_apache(), tp, FILES, run_case, versions=HTTPD, stress=True)
    st = r.stress
    assert st is not None and st.skipped is None and st.tried > 5
    assert [h.name for h in st.got_through] == ["dots-nibble-encoded"]
    assert "%%32%65" in str(st.got_through[0].requests[0]["path"])
    assert len(st.held) == len(st.reached) - 1 and not st.failed
    assert "got past your mitigation" in r.summary
    # the stress runs build the same setups as the cases
    assert {tp.config_source for tp in seen[3:]} == {"setup:as_uploaded", "setup:mitigation"}


def test_stress_test_skips_when_the_mitigation_already_fails() -> None:
    outcomes = {
        "as_uploaded": ExploitOutcome.HIT,
        "mitigation": ExploitOutcome.HIT,
        "upgrade": ExploitOutcome.MISS,
    }
    r = sl.run(
        _apache(), _plan("CVE-2021-41773"), FILES, _run(outcomes, []), versions=HTTPD, stress=True
    )
    assert r.stress is not None and "already fails" in (r.stress.skipped or "")


def test_stress_test_varies_the_request_that_works_on_the_users_setup() -> None:
    # The stock httpd.conf has no /icons/ alias: only the /cgi-bin/ request works there, so the
    # rewrites must come from it, not from the main request.
    def run_case(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        assert tp.entry is not None
        name = tp.config_source.removeprefix("setup:")
        paths = [str(r.get("path")) for r in tp.entry.verifier.requests]
        cgi = [p for p in paths if p.startswith("/cgi-bin/")]  # a case sends every request
        if name == "as_uploaded":
            return (ExploitOutcome.HIT if cgi else ExploitOutcome.MISS), "a"
        if name == "mitigation":
            nibble = any("%%32%65" in p for p in cgi)
            return (ExploitOutcome.HIT if nibble else ExploitOutcome.MISS), "m"
        return ExploitOutcome.MISS, "u"

    r = sl.run(_apache(), _plan("CVE-2021-41773"), FILES, run_case, versions=HTTPD, stress=True)
    st = r.stress
    assert st is not None
    assert "cgi-bin-base" in st.reached and "verifier" not in st.reached
    assert any(n.startswith("cgi-bin-base+") for n in st.reached)
    assert "cgi-bin-base+dots-nibble-encoded" in [h.name for h in st.got_through]
