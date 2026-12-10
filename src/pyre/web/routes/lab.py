"""Web routes: lab."""

from __future__ import annotations

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    labvm = w.labvm
    jobs = w.jobs
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm
    lab_targets = w.lab_targets

    @app.get("/lab")
    def lab_page(request: Request) -> Response:
        targets, targets_error = lab_targets()
        recent = [j for j in jobs.list() if j.kind in ("target_up", "target_down")][:8]
        return page(
            request,
            "lab.html",
            {
                "targets": targets,
                "targets_error": targets_error,
                "can_sync": labvm.can_sync,
                "last_sync": jobs.latest("lab_sync"),
                "host": labvm.host,
                "template_found": labvm.template_found,
                "recent": recent,
            },
        )

    @app.post("/lab/doctor")
    def lab_doctor(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = lab.doctor(io.line)
            io.link("/lab")
            return res

        return to_job(jobs.start("doctor", "Check the lab", work))

    @app.post("/lab/vm/start")
    def lab_vm_start(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)

        def work(io: JobIO) -> CommandResult:
            res = labvm.start(io.line)
            io.link("/lab")
            return res

        return to_job(jobs.start("vm_start", "Start the lab VM", work))

    @app.post("/lab/sync")
    def lab_sync(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = labvm.sync(io.line)
            if res.ok:
                io.link("/lab")
            return res

        return to_job(jobs.start("lab_sync", "Sync code to the lab", work))
