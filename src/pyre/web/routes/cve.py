"""Web routes: CVE workspace."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from ... import setup_check, vulners
from ... import user_poc as user_poc_mod
from ...endpoints import split_endpoints
from ...errors import InputError, PyreError
from ...poc_search import Selection, auto_select
from ...runstore import RunRecord
from ...sweep import SweepResult
from ...user_poc import UserPoc
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    VARIANTS,
    CommandResult,
    check_cve,
)
from ..views import (
    POC_ID_MAX,
    cve_steps,
    int_field,
    lab_error,
    parse_model,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    local = w.local
    jobs = w.jobs
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm
    lab_targets = w.lab_targets
    lab_state = w.lab_state

    @app.get("/cve/{cve}")
    def cve_page(request: Request, cve: str) -> Response:
        cve_id = check_cve(cve)
        if cve != cve_id:
            return RedirectResponse(f"/cve/{cve_id}", status_code=303)
        ctx = plan = None
        ctx_error = plan_error = None
        try:
            ctx = local.context(cve_id)
        except PyreError as exc:
            ctx_error = str(exc)
        if ctx is not None:
            try:
                plan = local.plan(cve_id, ctx)
            except PyreError as exc:
                plan_error = str(exc)
        targets, targets_error = lab_targets()
        targets = [t for t in targets if t.cve_id.upper() == cve_id]
        selection = local.selection(cve_id)
        runs = [r for r in local.records() if r.cve_id.upper() == cve_id]
        state = lab_state()
        detonating = next(
            (j for j in jobs.running() if j.kind == "detonate" and j.cve == cve_id), None
        )
        steps = cve_steps(state, ctx, ctx_error, plan, selection, runs)
        return page(
            request,
            "cve.html",
            {
                "cve": cve_id,
                "demo_setup": setup_check.demo_setup(cve_id) is not None,
                "ctx": ctx,
                "ctx_error": ctx_error,
                "plan": plan,
                "plan_error": plan_error,
                "targets": targets,
                "targets_error": targets_error,
                "selection": selection,
                "runs": runs,
                "steps": steps,
                "variants": VARIANTS,
                "detonating": detonating,
                "can_detonate": state.vm.running and plan is not None and plan.status == "ready",
                "samples": local.corpus_samples(cve_id),
                "sweep": local.sweep(cve_id),
                "sweeping": next(
                    (j for j in jobs.running() if j.kind == "sweep" and j.cve == cve_id), None
                ),
            },
        )

    @app.post("/cve/{cve}/sweep")
    def sweep_job(request: Request, cve: str, csrf: str = Form("")) -> RedirectResponse:
        """Version sweep in the lab: each version around the advisory's range, attacked with the
        verifier and its variants, compared with the advisory."""
        check_csrf(request, csrf)
        cve_id = check_cve(cve)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            io.line("Sweeping versions: each one built fresh and attacked with PYRE's requests.")
            res = lab.sweep(cve_id, io.line)
            result = parse_model(SweepResult, res)
            if not res.ok or result is None:
                io.fail(lab_error(res))
                return res
            local.save_sweep(result)
            io.link(f"/cve/{cve_id}#sweep")
            return res

        return to_job(jobs.start("sweep", f"Version sweep · {cve_id}", work, cve=cve_id))

    @app.get("/cve/{cve}/pocs")
    def pocs_page(request: Request, cve: str) -> Response:
        cve_id = check_cve(cve)
        result = error = None
        try:
            result = local.poc_search(cve_id)
        except PyreError as exc:
            error = str(exc)
        selection = local.selection(cve_id)
        chosen = set(selection.ids) if selection else set()
        languages = sorted({c.language for c in result.candidates if c.language}) if result else []
        return page(
            request,
            "pocs.html",
            {
                "cve": cve_id,
                "result": result,
                "error": error,
                "selection": selection,
                "chosen": chosen,
                "languages": languages,
                "vulners_key": vulners.key_source(),
            },
        )

    @app.post("/cve/{cve}/pocs/vulners")
    def pocs_vulners(
        request: Request,
        cve: str,
        csrf: str = Form(""),
        action: Literal["connect", "disconnect"] = Form("connect"),
        key: str = Form(""),
    ) -> RedirectResponse:
        """The user's own Vulners key: stored for this user only, never sent back to the page."""
        check_csrf(request, csrf)
        cve_id = check_cve(cve)
        if action == "connect":
            vulners.save_key(key)
        else:
            vulners.forget_key()
        return RedirectResponse(f"/cve/{cve_id}/pocs#sources", status_code=303)

    @app.post("/cve/{cve}/pocs/select")
    async def pocs_select(request: Request, cve: str) -> RedirectResponse:
        form = await request.form()
        check_csrf(request, str(form.get("csrf", "")))
        cve_id = check_cve(cve)
        mode = str(form.get("mode", "manual"))
        result = local.poc_search(cve_id)
        known = {c.id for c in result.candidates}
        if mode == "auto":
            max_count = int_field(form.get("max"), 5, 1, 50)
            min_stars = int_field(form.get("min_stars"), 0, 0, 1_000_000)
            lang = str(form.get("lang", "")).strip()
            if lang and lang not in {c.language for c in result.candidates if c.language}:
                raise InputError(f"unknown language: {lang!r}")
            ids = auto_select(
                result, max_count=max_count, min_stars=min_stars, languages=[lang] if lang else None
            )
            filters: dict[str, str | int] = {"max": max_count, "min_stars": min_stars, "lang": lang}
        elif mode == "manual":
            ids = [str(v) for v in form.getlist("ids")]
            for i in ids:
                if len(i) > POC_ID_MAX or i not in known:
                    raise InputError(f"unknown PoC candidate: {i[:80]!r}")
            ids = list(dict.fromkeys(ids))
            filters = {}
        else:
            raise InputError(f"invalid selection mode: {mode[:20]!r}")
        local.save_selection(
            Selection(
                cve_id=cve_id,
                mode="auto" if mode == "auto" else "manual",
                ids=ids,
                filters=filters,
            )
        )
        return RedirectResponse(f"/cve/{cve_id}#pocs", status_code=303)

    def detonation_job(
        cve_id: str,
        declared: list[str],
        what: str,
        *,
        sample: str | None = None,
        user_poc: UserPoc | None = None,
    ) -> RedirectResponse:
        def work(io: JobIO) -> CommandResult:
            if declared:
                io.line(f"Declared endpoints (intended, not Threat): {', '.join(declared)}")
            if user_poc is not None:
                io.line(
                    f"Your PoC: {len(user_poc.files)} file(s), runs as `{user_poc.command}` "
                    "in the researcher box only."
                )
            res = lab.detonate(
                cve_id, io.line, allowed_egress=declared, sample=sample, user_poc=user_poc
            )
            if not res.ok:
                io.fail(lab_error(res))
                return res
            try:
                rec = RunRecord.model_validate_json(res.stdout)
            except ValidationError:
                io.fail("The lab finished but its result could not be read.")
                return CommandResult(1, res.stdout, res.stderr)
            io.line("Copying run artifacts from the lab…")
            exported = lab.export_run(rec.run_id)
            if not exported.ok:
                io.fail(f"Could not copy the run from the lab: {exported.stderr.strip()[-500:]}")
                return CommandResult(1, "", exported.stderr)
            local.import_run(exported.data, rec.run_id)
            io.line(f"Saved run {rec.run_id}")
            io.link(f"/runs/{rec.run_id}")
            return res

        job = jobs.start("detonate", f"Detonate {cve_id} · {what}", work, cve=cve_id)
        return to_job(job)

    @app.post("/cve/{cve}/detonate")
    def detonate(
        request: Request,
        cve: str,
        csrf: str = Form(""),
        endpoints: str = Form(""),
        sample: str = Form(""),
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        cve_id = check_cve(cve)
        declared = split_endpoints(endpoints)  # user input only; InputError → 400
        sample_id = sample.strip() or None
        if sample_id is not None and sample_id not in {s.id for s in local.corpus_samples(cve_id)}:
            raise InputError(f"unknown corpus sample for {cve_id}: {sample_id[:40]!r}")
        require_vm()
        what = f"sample {sample_id}" if sample_id else "null PoC"
        return detonation_job(cve_id, declared, what, sample=sample_id)

    @app.post("/cve/{cve}/upload-poc")
    async def upload_poc(request: Request, cve: str) -> RedirectResponse:
        """The user's own PoC: files read in memory, sent to the lab on stdin, run only in the
        researcher box. Its Python packages, if any, are downloaded by the lab, not here."""
        form = await request.form()
        check_csrf(request, str(form.get("csrf", "")))
        cve_id = check_cve(cve)
        declared = split_endpoints(str(form.get("endpoints", "")))
        uploads: list[tuple[str, bytes]] = []
        budget = user_poc_mod.MAX_TOTAL_BYTES
        for item in form.getlist("files"):
            if isinstance(item, str) or not item.filename:
                continue
            data = await item.read(budget + 1)
            budget -= len(data)
            if budget < 0:
                raise InputError(
                    f"the upload is larger than {user_poc_mod.MAX_TOTAL_BYTES // (1024 * 1024)} MB"
                )
            uploads.append((item.filename, data))
        if not uploads:
            raise InputError("choose the PoC's files (or one .zip / .tar.gz)")
        listen = [
            int_field(p, 0, 1, 65535) for p in str(form.get("listen", "")).replace(",", " ").split()
        ]
        name = uploads[0][0] if len(uploads) == 1 else f"{len(uploads)} files"
        try:
            poc = UserPoc.build(
                user_poc_mod.unpack(uploads),
                str(form.get("command", "")).strip(),
                name=name,
                timeout_s=int_field(form.get("timeout"), 60, 5, 600),
                listeners=listen,
                install=form.get("install") == "1",
                packages=str(form.get("packages", "")).replace(",", " ").split(),
            )
        except ValidationError as exc:
            raise InputError(f"your PoC: {exc.errors()[0]['msg']}") from exc
        require_vm()
        return detonation_job(cve_id, declared, f"your PoC ({poc.name})", user_poc=poc)
