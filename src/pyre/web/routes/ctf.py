"""Web routes: CTF lab."""

from __future__ import annotations

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from ...ctf import Challenge
from ...errors import InputError
from ...lab.ctf_run import Machine, free_port
from ..deps import WebCtx
from ..jobs import JobIO
from ..labclient import (
    CommandResult,
    check_challenge_id,
    check_run_id,
)
from ..views import (
    MACHINES,
    lab_error,
    parse_model,
)


def register(app: FastAPI, w: WebCtx) -> None:
    lab = w.lab
    labvm = w.labvm
    local = w.local
    jobs = w.jobs
    ssh_tunnels = w.tunnels
    page = w.page
    check_csrf = w.check_csrf
    to_job = w.to_job
    require_vm = w.require_vm

    def ctf_machines() -> tuple[dict[str, Machine], str | None]:
        if not labvm.status().running:
            return {}, "The lab VM is not running: machines cannot start or be listed."
        res = lab.ctf_ls()
        if not res.ok:
            return {}, lab_error(res)
        try:
            return {m.id: m for m in MACHINES.validate_json(res.stdout or "[]")}, None
        except ValidationError:
            return {}, "Could not read the machine list from the lab."

    def known_challenge(cid: str) -> tuple[str, Challenge]:
        try:
            return local.challenge(check_challenge_id(cid))
        except InputError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/ctf")
    def ctf_page(request: Request) -> Response:
        machines, error = ctf_machines()
        rows = [
            (run_id, ch, machines.get(ch.id), ssh_tunnels.port(ch.id))
            for run_id, ch in local.challenges()
        ]
        return page(request, "ctf.html", {"rows": rows, "machines_error": error})

    @app.get("/ctf/{cid}")
    def ctf_challenge_page(request: Request, cid: str, flag: str = "") -> Response:
        run_id, ch = known_challenge(cid)
        machines, error = ctf_machines()
        return page(
            request,
            "ctf_challenge.html",
            {
                "ch": ch,
                "run_id": run_id,
                "machine": machines.get(ch.id),
                "machines_error": error,
                "tunnel_port": ssh_tunnels.port(ch.id),
                "flag_result": flag if flag in ("ok", "wrong") else None,
                "writeup": local.challenge_text(ch.id, "solve/WRITEUP.md"),
                "solve": local.challenge_text(ch.id, "solve/solve.py"),
            },
        )

    @app.post("/runs/{run_id}/ctf")
    def run_ctf_build(request: Request, run_id: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        rid = check_run_id(run_id)
        local.record(rid)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            io.line(
                "Building a CTF challenge: the machine is this run's verified target, the solve "
                "is its clean check (never the PoC's code)."
            )
            res = lab.ctf_build(rid, io.line)
            if not res.ok:
                io.fail(lab_error(res))
                return res
            ch = parse_model(Challenge, res)
            exported = lab.export_run(rid)
            if not exported.ok:
                io.fail(f"Could not copy the run from the lab: {exported.stderr.strip()[-500:]}")
                return CommandResult(1, "", exported.stderr)
            local.import_run(exported.data, rid)
            if ch is None:
                io.fail("The lab did not return the challenge.")
                return CommandResult(1, "", "")
            io.link(f"/ctf/{ch.id}")
            return res

        return to_job(jobs.start("ctf_build", f"CTF challenge · {rid}", work))

    @app.post("/ctf/{cid}/start")
    def ctf_start(request: Request, cid: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        _, ch = known_challenge(cid)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            machines, _ = ctf_machines()
            up = machines.get(ch.id)
            if up is not None and up.port:
                port = up.port
                io.line(f"The machine is already up in the lab on 127.0.0.1:{port}.")
            else:
                used = {m.port for m in machines.values() if m.port} | ssh_tunnels.ports_in_use()
                port = free_port(frozenset(used))
                io.line(f"Starting the machine in the lab on 127.0.0.1:{port} (builds it once)…")
                res = lab.ctf_up(ch.id, port, io.line)
                if not res.ok:
                    io.fail(lab_error(res))
                    return res
            ssh_tunnels.start(ch.id, port)
            io.line(f"Ready: http://127.0.0.1:{port}/ on this machine leads to it (ssh forward).")
            io.link(f"/ctf/{ch.id}#play")
            return CommandResult(0, "", "")

        return to_job(jobs.start("ctf_up", f"Start CTF machine · {ch.id}", work))

    @app.post("/ctf/{cid}/stop")
    def ctf_stop(request: Request, cid: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        _, ch = known_challenge(cid)
        require_vm()

        def work(io: JobIO) -> CommandResult:
            ssh_tunnels.stop(ch.id)
            io.line("Stopping the machine and removing it from the lab…")
            res = lab.ctf_down(ch.id, io.line)
            if not res.ok:
                io.fail(lab_error(res))
                return res
            io.link(f"/ctf/{ch.id}")
            return res

        return to_job(jobs.start("ctf_down", f"Stop CTF machine · {ch.id}", work))

    @app.post("/ctf/{cid}/flag")
    def ctf_flag(
        request: Request, cid: str, csrf: str = Form(""), flag: str = Form("")
    ) -> RedirectResponse:
        check_csrf(request, csrf)
        _, ch = known_challenge(cid)
        result = "ok" if ch.check_flag(flag[:200]) else "wrong"
        return RedirectResponse(f"/ctf/{ch.id}?flag={result}#play", status_code=303)

    @app.get("/ctf/{cid}/download")
    def ctf_download(cid: str) -> Response:
        _, ch = known_challenge(cid)
        return Response(
            local.challenge_archive(ch.id),
            media_type="application/gzip",
            headers={"Content-Disposition": f'attachment; filename="{ch.id}.tar.gz"'},
        )

    @app.post("/samples/{name}")
    def play_sample(request: Request, name: str, csrf: str = Form("")) -> RedirectResponse:
        check_csrf(request, csrf)
        rec = local.play_sample(name)
        return RedirectResponse(f"/runs/{rec.run_id}", status_code=303)
