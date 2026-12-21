"""PYRE web interface (127.0.0.1 only), the tool's only user interface.

Flow: enter CVE → context and target plan → pick PoC candidates → detonation in the lab
(watched live) → verdict and evidence. Work on the host (Mac or Linux) calls the core
directly (`services.py`); lab jobs go to the lab over ssh (`labclient.py`, `labconn.py`). Long jobs
run in the background in `jobs.py`; their output streams over SSE.

Steps awaiting user approval (verifier requests, downloading the PoC into quarantine,
running a real PoC) are visible in the interface but locked.

Security: Host header localhost only (against DNS rebinding), a CSRF token on every
state-changing POST (cookie + hidden field or `X-CSRF-Token` header), Jinja autoescape
on, no CORS, strict CSP (no inline script or style). PoC content is shown only as the single,
escaped, length-capped lines a static finding cites (the Code card); never whole files.
"""

from __future__ import annotations

import atexit
import secrets
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..errors import InputError
from .deps import WebCtx
from .jobs import JobRegistry
from .labclient import (
    Lab,
    LabClient,
    LabVm,
    SshLabClient,
)
from .labconn import LabSettings
from .routes import register_all
from .services import Local
from .tunnels import Tunnels
from .views import (
    CSRF_COOKIE,
    DEFAULT_HOSTS,
    HERE,
    SOURCE_NAMES,
    SUB_DECISION_INFO,
    fmt_ago,
    fmt_code_spans,
    fmt_diff_lines,
    fmt_size,
    fmt_when,
    same_origin,
)


def create_app(
    lab_client: LabClient | None = None,
    *,
    runs_dir: Path | None = None,
    vm: LabVm | None = None,
    allowed_hosts: tuple[str, ...] = DEFAULT_HOSTS,
    tunnels: Tunnels | None = None,
    settings: LabSettings | None = None,
) -> FastAPI:
    app = FastAPI(title="PYRE", docs_url=None, redoc_url=None, openapi_url=None)
    # One lab choice shared by everything that talks to the lab.
    settings = settings or (vm.settings if vm is not None else LabSettings.load())
    lab = Lab(lab_client or SshLabClient(settings))
    labvm = vm or LabVm(settings=settings)
    labvm.settings = settings
    local = Local(runs_dir)
    jobs = JobRegistry()
    ssh_tunnels = tunnels or Tunnels(settings=settings)
    ssh_tunnels.settings = settings
    atexit.register(ssh_tunnels.stop_all)  # forwards to CTF machines end with the web app
    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=True)
    env.filters["ago"] = fmt_ago
    env.filters["code_spans"] = fmt_code_spans
    env.filters["diff_lines"] = fmt_diff_lines
    env.filters["when"] = fmt_when
    env.filters["size"] = fmt_size
    env.filters["pct"] = lambda v: f"{round(float(v) * 100)}"
    env.globals["SUB_DECISION_INFO"] = SUB_DECISION_INFO  # also used inside imported macros
    env.globals["SOURCE_NAMES"] = SOURCE_NAMES
    templates = Jinja2Templates(env=env)
    w = WebCtx(lab, labvm, local, jobs, ssh_tunnels, templates, settings)

    app.state.lab = lab
    app.state.vm = labvm
    app.state.local = local
    app.state.jobs = jobs
    app.state.tunnels = ssh_tunnels

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.method not in ("GET", "HEAD") and not same_origin(request):
            return Response("cross-origin request rejected", status_code=403)
        token = request.cookies.get(CSRF_COOKIE)
        new_token = None
        if not token or len(token) != 43:
            token = new_token = secrets.token_urlsafe(32)
        request.state.csrf = token
        response = await call_next(request)
        if new_token:
            response.set_cookie(CSRF_COOKIE, new_token, httponly=True, samesite="strict", path="/")
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # same-origin, not no-referrer: under no-referrer Chromium sends `Origin: null` on our own
        # form POSTs, which the same-origin check must reject. Nothing is sent to other sites.
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(InputError)
    async def input_error(request: Request, exc: InputError) -> Response:
        return w.page(
            request, "error.html", {"title": "Invalid input", "message": str(exc)}, status_code=400
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code == 405:
            return Response("method not allowed", status_code=405)
        titles = {403: "Request rejected", 404: "Not found", 409: "Not possible right now"}
        return w.page(
            request,
            "error.html",
            {"title": titles.get(exc.status_code, "Error"), "message": str(exc.detail)},
            status_code=exc.status_code,
        )

    register_all(app, w)

    return app


def serve(port: int = 8765, runs_dir: Path | None = None) -> None:
    """Listens on 127.0.0.1 only."""
    import uvicorn

    app = create_app(runs_dir=runs_dir)
    print(f"PYRE web: http://127.0.0.1:{port}/", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", server_header=False)


def main() -> None:
    """`pyre-web` / `python -m pyre.web` entry point."""
    import argparse

    ap = argparse.ArgumentParser(prog="pyre-web", description="PYRE web interface (127.0.0.1 only)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--runs-dir", type=Path, default=None, help="run store (default: ./runs)")
    ns = ap.parse_args()
    if not 1024 <= ns.port <= 65535:
        ap.error("port must be between 1024 and 65535")
    serve(port=ns.port, runs_dir=ns.runs_dir)
