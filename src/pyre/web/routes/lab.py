"""Web routes: lab."""

from __future__ import annotations

import shlex
from typing import Literal

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
)
from ..labconn import LabConfig

BOOTSTRAP = "cd ~/pyre && sudo bash lab/bootstrap.sh"


def bootstrap_command(cfg: LabConfig) -> str:
    """What the user runs once to install the lab software on their own host."""
    argv = ["ssh"]
    if cfg.port:
        argv += ["-p", str(cfg.port)]
    if cfg.identity:
        argv += ["-i", cfg.identity]
    return shlex.join([*argv, cfg.host or "user@lab-host", BOOTSTRAP])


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
                "lab_cfg": w.settings.config(),
                "bootstrap_cmd": bootstrap_command(w.settings.config()),
            },
        )

    @app.post("/lab/connection")
    def lab_connection(
        request: Request,
        csrf: str = Form(""),
        kind: Literal["lima", "ssh"] = Form("lima"),
        host: str = Form(""),
        port: str = Form(""),
        identity: str = Form(""),
    ) -> RedirectResponse:
        """Where the lab runs. Saved to the lab config; checks of the old lab stop counting."""
        check_csrf(request, csrf)
        port_n = int(port) if port.strip().isdigit() else None
        w.settings.update(LabConfig(kind=kind, host=host, port=port_n, identity=identity or None))
        labvm.forget()
        return RedirectResponse("/lab#connection", status_code=303)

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
