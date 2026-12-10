"""Web routes: testbed."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from ... import testbed
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
)
from ..services import TestbedResult
from ..views import (
    lab_error,
    testbed_matrix,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    local = w.local
    jobs = w.jobs
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm

    @app.get("/testbed")
    def testbed_page(request: Request) -> Response:
        scenarios = local.testbed_scenarios()
        last_run = local.latest_testbed("run")
        cols, rows = testbed_matrix(last_run, [s.id for s in scenarios])
        running = next(
            (
                j
                for j in jobs.list()
                if j.kind in ("testbed_check", "testbed_run") and j.status == "running"
            ),
            None,
        )
        return page(
            request,
            "testbed.html",
            {
                "apps": local.testbed_apps(),
                "scenarios": scenarios,
                "last_check": local.latest_testbed("check"),
                "last_run": last_run,
                "cols": cols,
                "rows": rows,
                "accuracy": testbed.corner_accuracy(last_run.runs, scenarios) if last_run else [],
                "running": running,
            },
        )

    def _testbed_ids(app_id: str, scenario_id: str | None = None) -> None:
        if app_id != "all" and app_id not in {a.id for a in local.testbed_apps()}:
            raise HTTPException(status_code=400, detail=f"Unknown testbed app: {app_id}")
        known = {s.id for s in local.testbed_scenarios()}
        if scenario_id is not None and scenario_id != "all" and scenario_id not in known:
            raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario_id}")

    @app.post("/testbed/check")
    def testbed_check(
        request: Request,
        csrf: str = Form(""),
        app_id: str = Form("all"),
        variant: str = Form("all"),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        _testbed_ids(app_id)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = lab.testbed_check(app_id, variant, io.line)
            try:
                result = TestbedResult.model_validate(
                    {
                        "kind": "check",
                        "created_at": datetime.now(UTC),
                        "checks": json.loads(res.stdout),
                    }
                )
            except (ValueError, ValidationError):
                io.fail(lab_error(res))
                return res
            local.save_testbed(result)
            io.line(f"{sum(r.ok for r in result.checks)}/{len(result.checks)} bring-ups passed")
            io.link("/testbed")
            return CommandResult(0, res.stdout, res.stderr)

        return to_job(jobs.start("testbed_check", "Testbed · bring-up check", work))

    @app.post("/testbed/run")
    def testbed_run(
        request: Request,
        csrf: str = Form(""),
        app_id: str = Form("all"),
        scenario_id: str = Form("all"),
        variant: str = Form("all"),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        _testbed_ids(app_id, scenario_id)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = lab.testbed_run(app_id, scenario_id, variant, io.line)
            try:
                result = TestbedResult.model_validate(
                    {"kind": "run", "created_at": datetime.now(UTC), "runs": json.loads(res.stdout)}
                )
            except (ValueError, ValidationError):
                io.fail(lab_error(res))
                return res
            io.line("Copying runs from the lab…")
            for r in result.runs:
                if r.error is not None:
                    continue
                exported = lab.export_run(r.run_id)
                if exported.ok:
                    local.import_run(exported.data, r.run_id)
                else:
                    io.line(f"Could not copy {r.run_id}: {exported.stderr.strip()[-200:]}")
            local.save_testbed(result)
            io.line(f"{sum(r.ok for r in result.runs)}/{len(result.runs)} runs matched")
            io.link("/testbed")
            return CommandResult(0, res.stdout, res.stderr)

        return to_job(jobs.start("testbed_run", "Testbed · scenario matrix", work))
