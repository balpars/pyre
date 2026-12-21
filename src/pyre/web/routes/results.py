"""Web routes: the results table of a CVE (one row per PoC) and running several PoCs in a row."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from ...errors import InputError
from ...models import Verdict
from ...runstore import RunRecord
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import CommandResult, check_cve
from ..views import lab_error, result_rows

MAX_BATCH = 20


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    local = w.local
    jobs = w.jobs

    @app.get("/cve/{cve}/results")
    def results_page(request: Request, cve: str) -> Response:
        cve_id = check_cve(cve)
        runs = [r for r in local.records() if r.cve_id.upper() == cve_id]
        rows = result_rows(runs, local.corpus_samples(cve_id))
        found = [r.run.verdict_report.verdict for r in rows if r.run]
        return w.page(
            request,
            "results.html",
            {
                "cve": cve_id,
                "rows": rows,
                "counts": {v: found.count(v) for v in Verdict},
                "to_run": any(r.sample_id for r in rows),
                "running": next(
                    (j for j in jobs.running() if j.kind == "detonate" and j.cve == cve_id), None
                ),
                "vm_up": w.lab_state().vm.running,
            },
        )

    @app.post("/cve/{cve}/results/run")
    async def run_several(request: Request, cve: str) -> RedirectResponse:
        """The picked samples, one after the other (the lab runs one PoC at a time). A run that
        fails does not stop the others."""
        form = await request.form()
        w.check_csrf(request, str(form.get("csrf", "")))
        cve_id = check_cve(cve)
        picked = list(dict.fromkeys(str(s) for s in form.getlist("sample")))
        known = {s.id for s in local.corpus_samples(cve_id)}
        if not picked:
            raise InputError("Pick at least one PoC to run.")
        if len(picked) > MAX_BATCH or not set(picked) <= known:
            raise InputError(f"unknown corpus sample for {cve_id}")
        w.require_vm()

        def work(io: JobIO) -> CommandResult:
            failed: list[str] = []
            for n, sample in enumerate(picked, 1):
                io.line(f"PoC {n} of {len(picked)}: {sample}")
                res = lab.detonate(cve_id, io.line, sample=sample)
                problem = "" if res.ok else lab_error(res)
                if not problem:
                    try:
                        rec = RunRecord.model_validate_json(res.stdout)
                    except ValidationError:
                        problem = "its result could not be read"
                    else:
                        exported = lab.export_run(rec.run_id)
                        if exported.ok:
                            local.import_run(exported.data, rec.run_id)
                            io.line(f"Saved run {rec.run_id}")
                        else:
                            problem = "its run could not be copied from the lab"
                if problem:
                    failed.append(sample)
                    io.line(f"{sample} failed: {problem}")
            io.link(f"/cve/{cve_id}/results")
            if failed:
                io.fail(f"{len(failed)} of {len(picked)} did not finish: {', '.join(failed)}")
            return CommandResult(1 if failed else 0, "", "")

        title = f"Detonate {cve_id} · {len(picked)} PoC{'s' if len(picked) != 1 else ''}"
        return w.to_job(jobs.start("detonate", title, work, cve=cve_id))
