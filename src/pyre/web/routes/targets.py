"""Web routes: targets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse, Response

from ... import setup_check, target_builder
from ...errors import InputError
from ...lab import setup_lab
from ...setup_check import SetupFile
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
    check_cve,
    check_target_id,
    check_variant,
)
from ..views import (
    lab_error,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    local = w.local
    jobs = w.jobs
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm

    async def setup_files(form: Any) -> list[SetupFile]:
        """The user's files from the form: uploads (`files`), or texts posted back from the answer
        page (`fname` / `ftext` pairs) so the model or the lab can use them without a re-upload.
        Read in memory only."""
        given: list[SetupFile] = []
        for item in form.getlist("files"):
            if isinstance(item, str) or not item.filename:
                continue
            data = await item.read(setup_check.MAX_FILE_BYTES + 1)
            if len(data) > setup_check.MAX_FILE_BYTES:
                raise InputError(f"{item.filename[:60]}: larger than 256 KB")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise InputError(f"{item.filename[:60]}: not a text file") from exc
            given.append(SetupFile(name=Path(item.filename).name, text=text))
        names, texts = form.getlist("fname"), form.getlist("ftext")
        if len(names) != len(texts):
            raise InputError("file names and texts do not match")
        for name, text in zip(names, texts, strict=True):
            if isinstance(name, str) and isinstance(text, str):
                given.append(SetupFile(name=Path(name).name, text=text.replace("\r\n", "\n")))
        return setup_check.validate_files(given)

    @app.post("/cve/{cve}/setup-check")
    async def setup_check_page(request: Request, cve: str) -> Response:
        """The user's own files against this CVE. Read in memory, never stored, never run."""
        form = await request.form()
        check_csrf(request, str(form.get("csrf", "")))
        cve_id = check_cve(cve)
        demo = setup_check.demo_setup(cve_id) if form.get("demo") else None
        # the demo's first post has no files; posted back from the answer page, it carries them
        posted = form.getlist("fname") or any(
            not isinstance(f, str) and f.filename for f in form.getlist("files")
        )
        given = demo.files if demo is not None and not posted else await setup_files(form)
        report, reading = local.setup_check(cve_id, given, ask_model=bool(form.get("ask_model")))
        lab_ready = setup_lab.supported(target_builder.load_catalog_entry(cve_id), report)
        ctx = {
            "cve": cve_id,
            "report": report,
            "reading": reading,
            "files": given,
            "lab_ready": lab_ready,
            "demo": demo is not None,
            # the demo's hand-written mitigation goes in the editor in place of PYRE's edit
            "mit_text": demo.mitigation if demo else {},
        }
        return page(request, "setup.html", ctx)

    @app.post("/cve/{cve}/setup-lab")
    async def setup_lab_job(request: Request, cve: str) -> Response:
        """Optional: rebuild the user's setup in the lab and test it before and after each fix.
        The files go to the lab on stdin, are used for the build and removed with the run."""
        form = await request.form()
        check_csrf(request, str(form.get("csrf", "")))
        cve_id = check_cve(cve)
        given = await setup_files(form)
        mitigation = {
            str(k).removeprefix("mitigation:"): str(v).replace("\r\n", "\n")
            for k, v in form.multi_items()
            if str(k).startswith("mitigation:") and isinstance(v, str)
        }
        require_vm()
        stress = bool(form.get("stress"))
        spec = json.dumps(
            {
                "files": [f.model_dump() for f in given],
                "mitigation": mitigation or None,
                "stress": stress,
            }
        )

        def work(io: JobIO) -> CommandResult:
            io.line("Rebuilding your setup in the lab: your version, your configuration.")
            io.line("Each case is a fresh target, attacked with PYRE's verifier requests.")
            if stress:
                io.line("Then the stress test: every variation that breaks your setup as uploaded")
                io.line("is tried against your mitigation. One run each, so this takes a while.")
            res = lab.setup_lab(cve_id, spec, io.line)
            if not res.ok:
                io.fail(lab_error(res))
            return res

        return to_job(jobs.start("setup_lab", f"Test my setup · {cve_id}", work, cve=cve_id))

    @app.get("/targets")
    def targets_legacy() -> RedirectResponse:
        return RedirectResponse("/lab#targets", status_code=303)

    @app.post("/targets/up")
    def targets_up(
        request: Request,
        cve: str = Form(...),
        variant: str = Form("vulnerable"),
        csrf: str = Form(""),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        cve_id, var = check_cve(cve), check_variant(variant)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = lab.target_up(cve_id, var, io.line)
            if res.ok:
                io.link(f"/cve/{cve_id}#target")
            return res

        return to_job(jobs.start("target_up", f"Bring up {cve_id} · {var}", work, cve=cve_id))

    @app.post("/targets/down")
    def targets_down(
        request: Request,
        target_id: str = Form(...),
        cve: str = Form(""),
        csrf: str = Form(""),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        tid = check_target_id(target_id)
        back = check_cve(cve) if cve else None
        require_vm()

        def work(io: JobIO) -> CommandResult:
            res = lab.target_down(tid, io.line)
            if res.ok:
                io.link(f"/cve/{back}#target" if back else "/lab#targets")
            return res

        return to_job(jobs.start("target_down", f"Tear down {tid}", work, cve=back))
