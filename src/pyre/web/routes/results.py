"""Web routes: the results table of a CVE (one row per PoC) and running several PoCs in a row."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response

from ...errors import InputError
from ...models import Verdict
from ..deps import WebCtx
from ..detonate import MAX_TRIES, DetonationFailed, detonate_once
from ..jobs import JobIO
from ..labclient import CommandResult, check_cve
from ..views import int_field, result_rows

MAX_BATCH = 30  # detonations in one job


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
        if not set(picked) <= known:
            raise InputError(f"unknown corpus sample for {cve_id}")
        tries = int_field(form.get("tries"), 1, 1, MAX_TRIES)
        if len(picked) * tries > MAX_BATCH:
            raise InputError(f"That is more than {MAX_BATCH} detonations. Pick fewer PoCs or tries.")
        w.require_vm()

        def work(io: JobIO) -> CommandResult:
            failed: list[str] = []
            todo = [(sample, n) for sample in picked for n in range(1, tries + 1)]
            for i, (sample, n) in enumerate(todo, 1):
                again = f", try {n} of {tries}" if tries > 1 else ""
                io.line(f"Run {i} of {len(todo)}: {sample}{again}")
                try:
                    detonate_once(io, lab, local, cve_id, sample=sample)
                except DetonationFailed as exc:
                    failed.append(sample + again)
                    io.line(f"{sample} failed: {exc}")
            io.link(f"/cve/{cve_id}/results")
            if failed:
                io.fail(f"{len(failed)} of {len(todo)} did not finish: {', '.join(failed)}")
            return CommandResult(1 if failed else 0, "", "")

        title = f"Detonate {cve_id} · {len(picked)} PoC{'s' if len(picked) != 1 else ''}"
        if tries > 1:
            title += f", {tries} times each"
        return w.to_job(jobs.start("detonate", title, work, cve=cve_id))
