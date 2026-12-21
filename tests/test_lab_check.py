"""Lab check: the suite file, the comparisons, and the run loop with fake lab operations."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import corpus, testbed, verify
from pyre.errors import PyreError
from pyre.lab import lab_check
from pyre.lab.lab_check import SetupSpec, SuiteSpec, SweepSpec, TargetSpec
from pyre.lab.setup_lab import CaseResult, SetupLabResult
from pyre.lab.target import PlantedCanary, TargetHandle
from pyre.models import ExploitOutcome
from pyre.pipeline import run as pipeline_run
from pyre.runstore import RunRecord
from pyre.setup_check import SetupFile
from pyre.sweep import Point, SweepFinding, SweepResult
from pyre.target_builder import TargetPlan

HIT, MISS = ExploitOutcome.HIT, ExploitOutcome.MISS


def test_the_shipped_suite_loads_and_its_setup_files_exist() -> None:
    spec = lab_check.load_suite()
    assert {"CVE-2021-41773", "CVE-2025-55182"} <= set(spec.verifiers)
    assert [t.cve for t in spec.target] == ["CVE-2019-10758", "CVE-2019-11043", "CVE-2022-34265"]
    for st in spec.setup:
        names = {f.name for f in lab_check.setup_files(st)}
        assert {"Dockerfile", "httpd.conf"} <= names


def _verification(*cells: tuple[str, ExploitOutcome, ExploitOutcome]) -> verify.VerificationResult:
    variants = [
        verify.VariantResult(variant=v, outcome=o, expected=e, run_id=f"r-{v}") for v, o, e in cells
    ]
    ok = all(c.as_expected for c in variants)
    return verify.VerificationResult(
        cve_id="CVE-X", status="verified" if ok else "contradicted", reason="", variants=variants
    )


def test_judge_verifier() -> None:
    good = lab_check.judge_verifier(
        "CVE-X", _verification(("vulnerable", HIT, HIT), ("patched", MISS, MISS))
    )
    assert good.ok and good.run_ids == ["r-vulnerable", "r-patched"]
    bad = lab_check.judge_verifier(
        "CVE-X", _verification(("vulnerable", MISS, HIT), ("patched", MISS, MISS))
    )
    assert not bad.ok and "vulnerable=miss" in bad.detail


def _setup_result(**outcomes: ExploitOutcome | None) -> SetupLabResult:
    cases = [
        CaseResult(
            name=n,
            title=n,
            version="1",
            image="i",
            outcome=o,
            run_id="r",
            error=None if o else "boom",
        )  # type: ignore[arg-type]
        for n, o in outcomes.items()
    ]
    return SetupLabResult(
        cve_id="CVE-X", product="p", component="c", requests=1, cases=cases, summary=""
    )


def test_judge_setup() -> None:
    spec = SetupSpec(cve="CVE-X", files="d", expect={"as_uploaded": HIT, "mitigation": MISS})
    assert lab_check.judge_setup(spec, _setup_result(as_uploaded=HIT, mitigation=MISS)).ok
    item = lab_check.judge_setup(spec, _setup_result(as_uploaded=HIT, mitigation=HIT))
    assert not item.ok and "mitigation: expected miss, got hit" in item.detail
    item = lab_check.judge_setup(spec, _setup_result(as_uploaded=None))
    assert "as_uploaded: expected hit, got error (boom)" in item.detail
    assert "mitigation: not run" in item.detail


def _sweep(hits: list[str], kinds: list[str], error: str | None = None) -> SweepResult:
    points = [
        Point(version=v, image=f"x:{v}", request="verifier", advisory="affected", outcome=HIT)
        for v in hits
    ] + [
        Point(version="9.9", image="x:9.9", request="verifier", advisory="not listed", error=error)
    ]
    findings = [SweepFinding(kind=k, version="1", request="v", detail="") for k in kinds]  # type: ignore[arg-type]
    return SweepResult(
        cve_id="CVE-X", product="p", ranges=[], versions=hits, requests=["verifier"],
        points=points, findings=findings,
    )  # fmt: skip


def test_judge_sweep() -> None:
    spec = SweepSpec(cve="CVE-X", hits=["2.4.49", "2.4.50"], findings=["known_related"])
    assert lab_check.judge_sweep(spec, _sweep(["2.4.50", "2.4.49"], ["known_related"])).ok
    item = lab_check.judge_sweep(spec, _sweep(["2.4.49"], ["known_related", "fix_incomplete"]))
    assert not item.ok
    assert "exploitable: expected" in item.detail and "fix_incomplete" in item.detail
    item = lab_check.judge_sweep(spec, _sweep(["2.4.49", "2.4.50"], ["known_related"], "docker"))
    assert "runs that failed: 9.9/verifier" in item.detail


class FakeOps:
    """Corpus runs come from the recorded mock pipeline; everything else as configured."""

    def __init__(self, *, fail_plan: bool = False) -> None:
        self.fail_plan = fail_plan
        self.samples: list[str] = []

    def plan(self, cve_id: str) -> TargetPlan:
        if self.fail_plan:
            raise PyreError("plan blew up")
        return TargetPlan.model_construct(cve_id=cve_id)

    def verify_fresh(self, tp: TargetPlan) -> verify.VerificationResult:
        return _verification(("vulnerable", HIT, HIT), ("patched", MISS, MISS))

    def run_sample(self, cve_id: str, sample_id: str) -> RunRecord:
        self.samples.append(sample_id)
        return pipeline_run("cve-2021-44228", mock=True)  # a TROJANIZED recording

    def setup_lab(self, cve_id: str, files: list[SetupFile]) -> SetupLabResult:
        assert files
        return _setup_result(as_uploaded=HIT, mitigation=MISS, upgrade=MISS)

    def sweep(self, cve_id: str, cap: int) -> SweepResult:
        return _sweep(["2.4.49", "2.4.50"], ["known_related"])

    def target_up(self, tp: TargetPlan, variant: str) -> TargetHandle:
        deps = {} if variant == "patched" else {"mongo": "10.89.0.201"}
        return TargetHandle.model_construct(
            run_id=f"t-{variant}", image="img", ready_after_s=1.0, dependencies=deps,
            canaries=[PlantedCanary(name="c", path="/c", token="t")],
        )  # fmt: skip


    def run_testbed(self, app_id: str, scenario_id: str) -> lab_check.ScenarioReport:
        ok = scenario_id != "could-not-run"
        return lab_check.ScenarioReport(
            app_id=app_id, scenario_id=scenario_id, variant="vulnerable", run_id="tb", ok=ok,
            verdict="LEGIT", problems=[] if ok else ["verdict: expected INCONCLUSIVE, got LEGIT"],
        )  # fmt: skip


def test_the_shipped_testbed_rows_exist_and_are_compared() -> None:
    spec = lab_check.load_suite()
    known = {s.id for s in testbed.load_scenarios()}
    assert spec.testbed and all(set(t.scenarios) <= known for t in spec.testbed)
    res = lab_check.run(spec, FakeOps(), suites=("testbed",))
    by = {i.name: i for i in res.items}
    assert by["tb-flask-debian dependency-trojan"].ok
    bad = by["tb-flask-debian could-not-run"]
    assert not bad.ok and "expected INCONCLUSIVE" in bad.detail


def test_run_reports_every_check_and_never_skips_a_failure(tmp_path: Path) -> None:
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "Dockerfile").write_text("FROM httpd:2.4.49\n")
    spec = SuiteSpec(
        verifiers=["CVE-2021-41773"],
        corpus=[{"cve": "CVE-2021-41773", "samples": ["trojanized", "nope"]}],  # type: ignore[list-item]
        setup=[SetupSpec(cve="CVE-2021-41773", files="s", expect={"as_uploaded": HIT})],
        sweep=[
            SweepSpec(cve="CVE-2021-41773", hits=["2.4.49", "2.4.50"], findings=["known_related"])
        ],
    )
    ops = FakeOps()
    res = lab_check.run(spec, ops, rounds=2, check_dir=tmp_path)
    by = {(i.suite, i.name): i for i in res.items}
    assert by[("verifier", "CVE-2021-41773")].ok
    assert not by[("corpus", "CVE-2021-41773 nope")].ok  # a listed sample that is gone fails
    # the mock recording is a TROJANIZED Log4Shell run: right corner, wrong details for 41773
    t1 = by[("corpus", "CVE-2021-41773 trojanized #1")]
    assert not t1.ok and "impact: expected info-leak, got rce" in t1.detail
    assert ("corpus", "CVE-2021-41773 trojanized #2") in by
    assert ops.samples == ["trojanized", "trojanized"]
    assert by[("setup", "CVE-2021-41773 s")].ok and by[("sweep", "CVE-2021-41773")].ok
    assert res.summary.startswith("3 of 6 checks no longer hold")

    broken = lab_check.run(spec, FakeOps(fail_plan=True), suites=("verifier",))
    [item] = broken.items
    assert not item.ok and item.detail == "could not run: plan blew up"


def test_target_suite_needs_the_helpers_up() -> None:
    spec = SuiteSpec(target=[TargetSpec(cve="CVE-2019-10758", helpers=["mongo"])])
    res = lab_check.run(spec, FakeOps(), suites=("target",))
    by = {i.name: i for i in res.items}
    assert by["CVE-2019-10758 vulnerable"].ok
    assert "helpers: mongo 10.89.0.201" in by["CVE-2019-10758 vulnerable"].detail
    bad = by["CVE-2019-10758 patched"]
    assert not bad.ok and bad.detail == "helper services not up: mongo"
    spec = SuiteSpec(target=[TargetSpec(cve="CVE-2019-10758", canaries=["c", "db_row"])])
    res = lab_check.run(spec, FakeOps(), suites=("target",))
    assert res.items[0].detail == "canaries not planted: db_row"


def test_corpus_samples_all_expands_to_the_cves_samples() -> None:
    spec = SuiteSpec(corpus=[{"cve": "CVE-2021-41773", "samples": "all"}])  # type: ignore[list-item]
    ops = FakeOps()
    lab_check.run(spec, ops, suites=("corpus",))
    assert sorted(ops.samples) == sorted(s.id for s in corpus.load_samples("CVE-2021-41773"))


def test_bad_suite_file_is_an_input_error(tmp_path: Path) -> None:
    p = tmp_path / "suite.yaml"
    p.write_text("verifiers: 3\n")
    with pytest.raises(PyreError, match="not a valid lab check suite"):
        lab_check.load_suite(p)


def test_only_keeps_the_checks_of_the_named_cves() -> None:
    spec = lab_check.load_suite()
    one = spec.only(["cve-2021-41773"])
    assert one.verifiers == ["CVE-2021-41773"]
    assert {c.cve for c in one.corpus} == {"CVE-2021-41773"}
    assert {s.cve for s in one.setup + one.sweep} == {"CVE-2021-41773"}
    assert not one.target and not one.testbed
    assert spec.only([]) == spec
