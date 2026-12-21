"""Web routes: runs."""

from __future__ import annotations

import time
from collections import Counter

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response

from ...errors import InputError, PyreError
from ...events import TelemetryObserved
from ...models import (
    ExploitOutcome,
    ThreatOutcome,
    Verdict,
)
from ...packages import missing_module
from ...timeline import rules_judge
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
    check_run_id,
)
from ..views import (
    NULL_POC_REF,
    lab_error,
    merged_timeline,
    replay_steps,
    sorted_evidence,
    verdict_quadrant,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    local = w.local
    jobs = w.jobs
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm

    @app.get("/runs")
    def runs_page(request: Request, verdict: str = "") -> Response:
        records = local.records()
        counts = Counter(r.verdict_report.verdict for r in records)
        selected = None
        if verdict:
            try:
                selected = Verdict(verdict)
            except ValueError as exc:
                raise InputError(f"unknown verdict: {verdict[:20]!r}") from exc
            records = [r for r in records if r.verdict_report.verdict is selected]
        return page(
            request,
            "runs.html",
            {"records": records, "counts": counts, "selected": selected},
        )

    def run_view(request: Request, run_id: str, *, replay: bool) -> Response:
        rid = check_run_id(run_id)
        try:
            saved = local.record(rid)
        except PyreError as exc:
            raise HTTPException(status_code=404, detail=f"Run not found: {rid}") from exc
        rec = local.replay(rid) if replay else saved
        obs = local.observation(rid)
        live = [e.event for e in local.events(rid) if isinstance(e, TelemetryObserved)]
        judgments = local.judgments(rid)  # after the replay: it may have added a line
        return page(
            request,
            "run.html",
            {
                "rec": rec,
                "saved": saved,
                "replay": replay,
                "obs": obs,
                "timeline": merged_timeline(obs, live),
                "can_play": bool(live) and saved.mode == "live",
                "judgments": list(reversed(judgments)),
                "quad": verdict_quadrant(rec.verdict_report),
                "evidence": sorted_evidence(rec.verdict_report),
                "raw_files": local.raw_files(rid),
                "is_null_poc": rec.poc.ref == NULL_POC_REF,
                "panel": local.panel(rid),
                "challenges": [ch for _, ch in local.challenges(rid)],
                "static": local.static(rid),
                "code_review": local.code_review(rid),
                "clean": local.clean_check(rid),
                "clean_files": [f for f in local.clean_files(rid) if f.name != "check.json"],
                "can_clean": rec.mode == "live"
                and rec.verdict_report.exploit_result.outcome is ExploitOutcome.HIT,
                "ExploitOutcome": ExploitOutcome,
                "missing_module": missing_module(rec.poc_claim),
                "ThreatOutcome": ThreatOutcome,
            },
        )

    @app.get("/regressions")
    def regressions_page(request: Request) -> Response:
        return page(
            request,
            "regressions.html",
            {"rows": local.regressions(), "total": len(local.records()), "judge": rules_judge()},
        )

    @app.get("/runs/{run_id}")
    def run_page(request: Request, run_id: str) -> Response:
        return run_view(request, run_id, replay=False)

    @app.get("/runs/{run_id}/replay")
    def run_replay(request: Request, run_id: str) -> Response:
        return run_view(request, run_id, replay=True)

    @app.post("/runs/{run_id}/play")
    def run_play(request: Request, run_id: str, csrf: str = Form("")) -> RedirectResponse:
        """The saved run once more in the live view. Needs no lab and no network: the events come
        from the run's own file, at the pace they had, with long waits cut short."""
        check_csrf(request, csrf)
        rid = check_run_id(run_id)
        rec = local.record(rid)
        steps = replay_steps(local.events(rid))
        if not steps:
            raise InputError("This run has no saved events to play.")

        def work(io: JobIO) -> CommandResult:
            for wait, line in steps:
                time.sleep(wait)
                io.line(line)
            io.link(f"/runs/{rid}")
            return CommandResult(0, "", "")

        what = rec.poc.name or rec.poc.ref
        return to_job(jobs.start("play", f"Replay {rec.cve_id} · {what}", work, cve=rec.cve_id))

    @app.get("/runs/{run_id}/raw/{name}")
    def run_raw(run_id: str, name: str) -> FileResponse:
        rid = check_run_id(run_id)
        path = local.raw_path(rid, name)
        return FileResponse(
            path,
            media_type="application/octet-stream",
            filename=f"{rid}-{path.name}",
            content_disposition_type="attachment",
        )

    @app.get("/runs/{run_id}/clean/{name}")
    def run_clean_file(run_id: str, name: str) -> FileResponse:
        rid = check_run_id(run_id)
        path = local.clean_path(rid, name)
        return FileResponse(
            path,
            media_type="application/octet-stream",
            filename=path.name,
            content_disposition_type="attachment",
        )

    @app.post("/runs/{run_id}/clean-check")
    def run_clean_check(request: Request, run_id: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        rid = check_run_id(run_id)
        local.record(rid)  # a known run
        require_vm()

        def work(io: JobIO) -> CommandResult:
            io.line("Building the clean check in the lab (replays on fresh targets)…")
            res = lab.clean_check(rid, io.line)
            if not res.ok:
                io.fail(lab_error(res))
                return res
            exported = lab.export_run(rid)
            if not exported.ok:
                io.fail(f"Could not copy the run from the lab: {exported.stderr.strip()[-500:]}")
                return CommandResult(1, "", exported.stderr)
            local.import_run(exported.data, rid)
            io.link(f"/runs/{rid}#clean-check")
            return res

        return to_job(jobs.start("clean_check", f"Clean check · {rid}", work))

    @app.post("/runs/{run_id}/judge")
    def run_judge(request: Request, run_id: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        rid = check_run_id(run_id)
        local.record(rid)

        def work(io: JobIO) -> CommandResult:
            io.line("Asking the LLM panel: each judge votes on its own, the majority decides.")
            try:
                result = local.run_panel(rid, progress=io.line)
            except PyreError as exc:
                io.fail(str(exc))
                return CommandResult(1, "", str(exc))
            valid = len(result.valid_votes)
            io.line(
                f"Panel verdict: {result.verdict.value} ({valid}/{len(result.votes)} valid votes)"
            )
            io.link(f"/runs/{rid}#panel")
            return CommandResult(0, "", "")

        return to_job(jobs.start("judge", f"LLM panel · {rid}", work))

    @app.post("/runs/{run_id}/code-review")
    def run_code_review(request: Request, run_id: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        rid = check_run_id(run_id)
        local.record(rid)

        def work(io: JobIO) -> CommandResult:
            io.line("The configured models read the PoC's code (comments left out), one per model.")
            try:
                result = local.run_code_review(rid, progress=io.line)
            except PyreError as exc:
                io.fail(str(exc))
                return CommandResult(1, "", str(exc))
            valid = len(result.valid_votes)
            io.line(f"Code review: {result.intent} ({valid}/{len(result.votes)} valid)")
            io.link(f"/runs/{rid}#code")
            return CommandResult(0, "", "")

        return to_job(jobs.start("code_review", f"Code review · {rid}", work))
