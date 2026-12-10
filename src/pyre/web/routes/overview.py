"""Web routes: overview."""

from __future__ import annotations

from collections import Counter

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response

from ..deps import WebCtx
from ..labclient import (
    check_cve,
)


def register(app: FastAPI, w: WebCtx) -> None:
    local = w.local
    page = w.page

    @app.get("/")
    def home(request: Request) -> Response:
        records = local.records()
        counts = Counter(r.verdict_report.verdict for r in records)
        return page(
            request,
            "home.html",
            {
                "recent": records[:6],
                "counts": counts,
                "total": len(records),
                "samples": local.samples(),
                "catalog": local.catalog_cves(),
            },
        )

    @app.get("/analyze")
    def analyze(cve: str = "") -> RedirectResponse:
        if not cve.strip():
            return RedirectResponse("/", status_code=303)
        return RedirectResponse(f"/cve/{check_cve(cve)}", status_code=303)

    @app.get("/cve")
    def cve_legacy(id: str = "") -> RedirectResponse:
        return analyze(id)
