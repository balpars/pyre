"""Web routes: lab."""

from __future__ import annotations

import shlex
from collections.abc import Callable
from typing import Literal

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    BOOTSTRAP,
    CommandResult,
    OnLine,
)
from ..labconn import LabConfig


def bootstrap_command(cfg: LabConfig) -> str:
    """What the user runs once to install the lab software on their own host."""
    argv = ["ssh"]
    if cfg.port:
        argv += ["-p", str(cfg.port)]
    if cfg.identity:
        argv += ["-i", cfg.identity]
    return shlex.join([*argv, cfg.host or "user@lab-host", BOOTSTRAP.replace("sudo -n ", "sudo ")])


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

    def start_doctor() -> str:
        def work(io: JobIO) -> CommandResult:
            res = lab.doctor(io.line)
            io.link("/lab")
            return res

        return jobs.start("doctor", "Check the lab", work).id

    @app.post("/lab/doctor")
    def lab_doctor(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        require_vm()
        return RedirectResponse(f"/jobs/{start_doctor()}", status_code=303)

    def setup_job(
        kind: Literal["lab_create", "lab_install", "lab_reset"],
        title: str,
        step: Callable[[OnLine], CommandResult],
    ) -> RedirectResponse:
        """Create, install or reset: one lab job at a time, then the lab check runs by itself."""
        if jobs.running():
            raise HTTPException(
                status_code=409,
                detail="Another job is running. Setting the lab up waits until it finishes.",
            )

        def work(io: JobIO) -> CommandResult:
            res = step(io.line)
            if res.ok:
                io.link(f"/jobs/{start_doctor()}")
            else:
                io.link("/lab")
            return res

        return to_job(jobs.start(kind, title, work))

    @app.post("/lab/create")
    def lab_create(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        return setup_job("lab_create", "Create the lab", labvm.create)

    @app.post("/lab/install")
    def lab_install(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        return setup_job("lab_install", "Install lab software", labvm.install)

    @app.post("/lab/reset")
    def lab_reset(request: Request, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        return setup_job("lab_reset", "Reset the lab", labvm.reset)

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
