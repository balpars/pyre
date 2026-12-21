"""Setup check, level 2 (optional): rebuild the user's setup in the lab and test it, before and
after each suggested fix. PYRE becomes a mitigation tester.

The default answer comes from the advisory (`setup_check`). This confirms it in practice. Cases,
each a fresh, fully sensed detonation of PYRE's verifier requests (`verifier:<cve>`), judged by
the exploit check from target-side telemetry, never from a response:

  as_uploaded  the user's version, the user's configuration
  mitigation   the user's version, the configuration with the mitigation edit (PYRE's suggested
               edit, or the user's own edited text: "does MY mitigation hold?")
  upgrade      the upgrade target, the user's configuration

Stress test (optional, `stress=True`): does the mitigation hold against easy variations of the
requests, not only PYRE's own? Every variation of the bypass probe (`pyre.bypass`: the catalog's
requests, their mechanical rewrites, optional model proposals) runs once against the setup as
uploaded; those that reach the bug there run against the mitigation. One that still works is a
way past the user's mitigation, shown with its request so the config can be fixed.

The model of the setup is the part the CVE is about: the product's image at the user's version
with the user's configuration files copied in where the catalog says (`setup_lab.config_files`),
or, for a recipe product (next.js), the recipe built at the user's version. The user's own
Dockerfile is not built (it may COPY files PYRE does not have, or run anything).

HIT means PYRE's requests worked. MISS means they did not; it does not prove the setup safe (the
bug may be reachable another way), so a MISS is reported as "PYRE's requests did not work".
The files exist in the lab only for the build: each run's work directory is removed after it.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from .. import setup_check, target_builder, target_select, verify
from ..bypass import Candidate, Probe
from ..catalog.vulhub import VulhubEnv
from ..context import CveContext
from ..errors import NotReadyError, PyreError
from ..models import ExploitOutcome
from ..setup_check import Component, SetupFile, SetupReport
from ..target_builder import TargetPlan
from .bypass_run import screen as bypass_screen
from .docker_runner import WORK_ROOT
from .shell import Shell
from .verify_run import make_run_variant

SETUP_DIR = "_setup"
CaseName = Literal["as_uploaded", "mitigation", "upgrade"]
RunCase = Callable[[TargetPlan], tuple[ExploitOutcome, str]]

TITLES: dict[str, str] = {
    "as_uploaded": "Your setup, as uploaded",
    "mitigation": "With the mitigation edit",
    "upgrade": "With the upgrade",
}


class LabCase(BaseModel):
    """One case to build: never serialized with the file texts (only their names)."""

    name: CaseName
    version: str
    image: str
    config: dict[str, str] = Field(default_factory=dict, exclude=True)  # file name -> text
    config_files: list[str] = Field(default_factory=list)
    edited: bool = False  # the mitigation text was edited by the user


class CaseResult(BaseModel):
    name: CaseName
    title: str
    version: str
    image: str
    config_files: list[str] = Field(default_factory=list)
    edited: bool = False
    outcome: ExploitOutcome | None = None
    run_id: str | None = None
    error: str | None = None

    @property
    def meaning(self) -> str:
        if self.error:
            return f"Could not test: {self.error}"
        return {
            ExploitOutcome.HIT: "Exploitable: PYRE's exploit requests worked.",
            ExploitOutcome.MISS: "PYRE's exploit requests did not work.",
            ExploitOutcome.UNKNOWN: "Could not measure (target sensors did not respond).",
            ExploitOutcome.NOT_RUN: "Could not measure (PYRE's request was never sent).",
        }[self.outcome or ExploitOutcome.UNKNOWN]


class StressHit(BaseModel):
    """A variation that got past the mitigation, with what it sent ({canary}: PYRE's canary)."""

    name: str
    source: str
    note: str = ""
    requests: list[dict[str, object]] = Field(default_factory=list)
    run_id: str | None = None


class StressResult(BaseModel):
    """The mitigation against every variation that reaches the bug on the setup as uploaded."""

    tried: int = 0
    reached: list[str] = Field(default_factory=list)  # broke the setup as uploaded
    got_through: list[StressHit] = Field(default_factory=list)  # also broke the mitigation
    held: list[str] = Field(default_factory=list)  # stopped by the mitigation
    failed: list[str] = Field(default_factory=list)  # a run that did not complete
    skipped: str | None = None  # why the stress test did not run

    @property
    def summary(self) -> str:
        if self.skipped:
            return f"Stress test not run: {self.skipped}"
        if not self.reached:
            return (
                f"Stress test: none of the {self.tried} variations reached the bug on your setup "
                "as uploaded, so there was nothing to try against the mitigation."
            )
        n = len(self.reached)
        if self.got_through:
            names = ", ".join(h.name for h in self.got_through)
            return (
                f"Stress test: {len(self.got_through)} of {n} working variations got past your "
                f"mitigation ({names}). It does not hold: see their requests."
            )
        tail = f" ({len(self.failed)} could not be run)" if self.failed else ""
        return (
            f"Stress test: your mitigation stopped all {len(self.held)} of {n} working "
            f"variations{tail}."
        )


class SetupLabResult(BaseModel):
    cve_id: str
    product: str
    component: str  # e.g. "httpd 2.4.49 (Dockerfile:3)"
    requests: int  # how many verifier requests each case sent
    cases: list[CaseResult]
    summary: str
    stress: StressResult | None = None


# ---------------------------------------------------------------------------- planning (pure)


def buildable(report: SetupReport) -> Component | None:
    """The affected component the lab can build: an image of a service product, or a recipe."""
    products = target_select.load_products()
    for c in report.components:
        info = products.get(c.product)
        if c.version is None or info is None:
            continue
        if (c.kind == "image" and info.kind == "service") or info.kind == "recipe":
            return c
    return None


def supported(entry: target_builder.CatalogEntry | None, report: SetupReport) -> bool:
    """Can the lab test this setup? A verifier to attack with, and a component to rebuild."""
    return (
        entry is not None and entry.verifier.status == "defined" and buildable(report) is not None
    )


def _component(report: SetupReport, ctx: CveContext) -> Component:
    c = buildable(report)
    if c is None:
        raise NotReadyError(
            "nothing in the files pins a version of a product PYRE can build in the lab "
            f"({', '.join(ctx.products) or '-'})"
        )
    return c


def _image(c: Component, version: str) -> str:
    info = target_select.load_products()[c.product]
    if info.kind == "recipe":
        assert info.recipe is not None
        return target_select.recipe_image(info.recipe, version)
    return f"{c.label}:{version}{c.tag_suffix}"


def _upgrade_target(report: SetupReport, c: Component) -> str | None:
    return next((u.target for u in report.upgrades if u.where == c.where), None)


def plan_cases(
    report: SetupReport,
    ctx: CveContext,
    entry: target_builder.CatalogEntry,
    files: list[SetupFile],
    *,
    mitigation_text: dict[str, str] | None = None,
) -> tuple[Component, list[LabCase]]:
    """The cases to run. `mitigation_text`: the user's own edited config (file name -> text);
    without it, PYRE's suggested mitigation edit is used, if there is one."""
    c = _component(report, ctx)
    assert c.version is not None
    wanted = entry.setup_lab.config_files if entry.setup_lab else {}
    given = {f.name: f.text for f in files if f.name in wanted}
    cases = [
        LabCase(
            name="as_uploaded",
            version=c.version,
            image=_image(c, c.version),
            config=given,
            config_files=sorted(given),
        )
    ]
    edit = next((e for e in report.edits if e.kind == "mitigate" and e.file in wanted), None)
    user = {k: v for k, v in (mitigation_text or {}).items() if k in wanted}
    if user or edit is not None:
        cfg = dict(given)
        if user:
            cfg.update(user)
        elif edit is not None:
            cfg[edit.file] = edit.new_text
        cases.append(
            LabCase(
                name="mitigation",
                version=c.version,
                image=_image(c, c.version),
                config=cfg,
                config_files=sorted(cfg),
                # the form always posts the text: it is the user's own only if it changed
                edited=any(
                    edit is None or k != edit.file or v != edit.new_text for k, v in user.items()
                ),
            )
        )
    target = _upgrade_target(report, c)
    if target:
        cases.append(
            LabCase(
                name="upgrade",
                version=target,
                image=_image(c, target),
                config=given,
                config_files=sorted(given),
            )
        )
    return c, cases


def case_plan(tp: TargetPlan, case: LabCase) -> TargetPlan:
    """The CVE's target plan with the case's build: the user's version and configuration."""
    entry = tp.entry
    if entry is None:
        raise NotReadyError(f"{tp.cve_id}: no catalog entry")
    service = entry.service or "target"
    paths = entry.setup_lab.config_files if entry.setup_lab else {}
    if case.image.startswith(f"{target_select.RECIPE_REPO}/"):
        recipe = case.image.split("/", 1)[1].split(":", 1)[0]
        env = target_builder.recipe_env(recipe, service=service, image=case.image)
        variant_by: Literal["image", "build_arg"] = "build_arg"
    else:
        lines = [f"FROM {case.image}"]
        files: dict[str, str] = {}
        for name, text in sorted(case.config.items()):
            files[f"setup/{name}"] = text
            lines.append(f"COPY setup/{name} {paths[name]}")
        files["Dockerfile"] = "\n".join(lines) + "\n"
        env = VulhubEnv(
            path=f"setup/{case.name}",
            commit="local",
            files=files,
            compose={"services": {service: {"build": "."}}},
            base_images=[case.image],
        )
        variant_by = "image"
    # Every known way in: the main verifier requests and the variants (e.g. a bypass encoding).
    verifier = entry.verifier.model_copy(update={"requests": entry.verifier.all_requests()})
    return tp.model_copy(
        update={
            "entry": entry.model_copy(update={"verifier": verifier}),
            "env": env,
            "variants": {"vulnerable": case.image},
            "variant_by": variant_by,
            "config_source": f"setup:{case.name}",
            "status": "ready",
            "problems": [],
        }
    )


def summarize(results: list[CaseResult]) -> str:
    by: dict[str, CaseResult] = {r.name: r for r in results}
    first = by.get("as_uploaded")
    if first is None or first.error or first.outcome is not ExploitOutcome.HIT:
        if first is not None and first.outcome is ExploitOutcome.MISS:
            head = (
                "Not reproduced: PYRE's exploit requests did not work against your setup as "
                "uploaded. That is not proof it is safe. The advisory still lists your version, "
                "so upgrade."
            )
        else:
            head = "Your setup could not be tested as uploaded, so the answer stays the advisory's."
        return head
    parts = ["Confirmed in the lab: your setup as uploaded is exploitable."]
    for name, what in (("mitigation", "the mitigation edit"), ("upgrade", "the upgrade")):
        r = by.get(name)
        if r is None:
            continue
        if r.error or r.outcome is ExploitOutcome.UNKNOWN:
            parts.append(f"With {what}: could not test.")
        elif r.outcome is ExploitOutcome.MISS:
            parts.append(f"With {what}, PYRE's exploit requests no longer work.")
        else:
            parts.append(f"With {what} it is STILL exploitable: that fix does not hold.")
    return " ".join(parts)


# ---------------------------------------------------------------------------- running


def run(
    ctx: CveContext,
    tp: TargetPlan,
    files: list[SetupFile],
    run_case: RunCase,
    *,
    versions: target_select.TagSource | None = None,
    mitigation_text: dict[str, str] | None = None,
    stress: bool = False,
    extra: list[Candidate] | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> SetupLabResult:
    if tp.entry is None or not tp.verifiable:
        raise NotReadyError(f"{tp.cve_id}: no verifier in the catalog, nothing to test with")
    report = setup_check.check(ctx, files, entry=tp.entry, versions=versions)
    c, cases = plan_cases(report, ctx, tp.entry, files, mitigation_text=mitigation_text)
    results: list[CaseResult] = []
    for case in cases:
        progress(f"{TITLES[case.name]}: building {case.image}")
        res = CaseResult(
            name=case.name,
            title=TITLES[case.name],
            version=case.version,
            image=case.image,
            config_files=case.config_files,
            edited=case.edited,
        )
        try:
            outcome, run_id = run_case(case_plan(tp, case))
            res = res.model_copy(update={"outcome": outcome, "run_id": run_id})
        except PyreError as exc:
            res = res.model_copy(update={"error": str(exc)[:500]})
        progress(f"{TITLES[case.name]}: {res.meaning}")
        results.append(res)
    summary = summarize(results)
    stressed = None
    if stress:
        stressed = stress_test(tp, cases, results, run_case, extra=extra, progress=progress)
        summary += " " + stressed.summary
    return SetupLabResult(
        cve_id=ctx.cve_id,
        product=c.product,
        component=f"{c.label} {c.version} ({c.where})",
        requests=len(tp.entry.verifier.all_requests()),
        cases=results,
        summary=summary,
        stress=stressed,
    )


def stress_test(
    tp: TargetPlan,
    cases: list[LabCase],
    results: list[CaseResult],
    run_case: RunCase,
    *,
    extra: list[Candidate] | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> StressResult:
    """Every variation on the setup as uploaded; those that break it, on the mitigation."""
    by_case = {c.name: c for c in cases}
    by_result = {r.name: r for r in results}
    mitigation = by_case.get("mitigation")
    if mitigation is None:
        return StressResult(skipped="there is no mitigation to test (no edit for this CVE).")
    first = by_result.get("as_uploaded")
    if first is None or first.outcome is not ExploitOutcome.HIT:
        return StressResult(
            skipped="your setup as uploaded was not shown exploitable, so a variation that "
            "fails against the mitigation would prove nothing."
        )
    if (m := by_result.get("mitigation")) is not None and m.outcome is ExploitOutcome.HIT:
        return StressResult(
            skipped="the mitigation already fails against PYRE's own requests. Fix that first."
        )

    def one(cand: Candidate, case: LabCase, step: str) -> Probe:
        progress(f"{step} {cand.name} ({cand.source}) on {TITLES[case.name].lower()}")
        probe = Probe(candidate=cand.name, target=case.name)
        try:
            outcome, run_id = run_case(_with_requests(case_plan(tp, case), cand.requests))
            probe = probe.model_copy(update={"outcome": outcome, "run_id": run_id})
        except PyreError as exc:
            probe = probe.model_copy(update={"error": str(exc)[:300]})
        progress(f"    → {probe.outcome.value if probe.outcome else 'error: ' + str(probe.error)}")
        return probe

    cands, screened = bypass_screen(tp, lambda c, step: one(c, by_case["as_uploaded"], step), extra)
    hit = {p.candidate for p in screened if p.outcome is ExploitOutcome.HIT}
    alive = [c for c in cands if c.name in hit]
    out = StressResult(tried=len(cands))
    out.reached = [c.name for c in alive]
    for i, cand in enumerate(alive, 1):
        p = one(cand, mitigation, f"[stress {i}/{len(alive)}]")
        if p.outcome is ExploitOutcome.HIT:
            out.got_through.append(
                StressHit(
                    name=cand.name,
                    source=cand.source,
                    note=cand.note,
                    requests=cand.requests,
                    run_id=p.run_id,
                )
            )
        elif p.outcome is ExploitOutcome.MISS:
            out.held.append(cand.name)
        else:
            out.failed.append(cand.name)
    return out


def _with_requests(tp: TargetPlan, requests: list[dict[str, object]]) -> TargetPlan:
    assert tp.entry is not None
    verifier = tp.entry.verifier.model_copy(update={"requests": requests})
    return tp.model_copy(update={"entry": tp.entry.model_copy(update={"verifier": verifier})})


def make_run_case(
    shell: Shell, raw_root: Path, run_variant: verify.RunVariant | None = None
) -> RunCase:
    """A case → one verifier detonation (`verify_run.make_run_variant`). The run's work directory
    (it holds the build context, i.e. the user's files) is removed afterwards, also on failure."""
    rv = run_variant or make_run_variant(shell, raw_root)

    def run_case(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        before = set(WORK_ROOT.iterdir()) if WORK_ROOT.is_dir() else set()
        try:
            return rv(tp, "vulnerable")
        finally:
            after = set(WORK_ROOT.iterdir()) if WORK_ROOT.is_dir() else set()
            for d in after - before:
                shutil.rmtree(d, ignore_errors=True)

    return run_case
