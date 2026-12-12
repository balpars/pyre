"""What every route module shares: the lab, the local store, jobs, templates and page helpers."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from ..lab.doctor import DoctorReport
from ..models import Verdict
from .jobs import Job, JobRegistry
from .labclient import Lab, LabVm
from .labconn import LabSettings
from .services import Local
from .tunnels import Tunnels
from .views import (
    CSRF_COOKIE,
    CSRF_HEADER,
    TARGET_ROWS,
    VERDICT_INFO,
    LabState,
    TargetRow,
    lab_error,
    parse_model,
)


@dataclass
class WebCtx:
    lab: Lab
    labvm: LabVm
    local: Local
    jobs: JobRegistry
    tunnels: Tunnels
    templates: Jinja2Templates
    settings: LabSettings

    def lab_state(self) -> LabState:
        job = self.jobs.latest("doctor")
        if job is not None and job.started < self.settings.changed_at:
            job = None  # a check of the lab used before the last change
        report = None
        if job is not None and job.result is not None:
            report = parse_model(DoctorReport, job.result)
        return LabState(
            vm=self.labvm.status(), doctor=report, doctor_job=job, conn=self.settings.connection()
        )

    def page(
        self, request: Request, name: str, ctx: dict[str, Any] | None = None, status_code: int = 200
    ) -> Response:
        data = {
            "csrf": request.state.csrf,
            "nav": request.url.path,
            "running_jobs": self.jobs.running(),
            "lab_state": self.lab_state(),
            "VERDICT_INFO": VERDICT_INFO,
            "Verdict": Verdict,
            **(ctx or {}),
        }
        return self.templates.TemplateResponse(request, name, data, status_code=status_code)

    @staticmethod
    def check_csrf(request: Request, form_token: str) -> None:
        cookie = request.cookies.get(CSRF_COOKIE, "")
        sent = form_token or request.headers.get(CSRF_HEADER, "")
        if not cookie or not sent or not hmac.compare_digest(cookie, sent):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")

    @staticmethod
    def to_job(job: Job) -> RedirectResponse:
        return RedirectResponse(f"/jobs/{job.id}", status_code=303)

    def require_vm(self) -> None:
        st = self.labvm.status()
        if not st.running:
            what = "lab host is not reachable" if st.remote else f"lab VM is not running ({st.status})"
            raise HTTPException(
                status_code=409, detail=f"The {what}. Check it on the Lab page."
            )

    def lab_targets(self) -> tuple[list[TargetRow], str | None]:
        if not self.labvm.status().running:
            return [], None
        res = self.lab.target_ls()
        if not res.ok:
            return [], lab_error(res)
        try:
            return TARGET_ROWS.validate_json(res.stdout or "[]"), None
        except ValidationError:
            return [], "Could not read the target list from the lab."
