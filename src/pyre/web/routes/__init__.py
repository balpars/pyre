"""Web routes, one module per feature. `register_all` adds them in this order (the order
matters where paths overlap)."""

from __future__ import annotations

from fastapi import FastAPI

from ..deps import WebCtx
from . import ctf, cve, jobs, lab, overview, results, runs, targets, testbed

MODULES = (overview, cve, results, targets, runs, ctf, lab, testbed, jobs)


def register_all(app: FastAPI, w: WebCtx) -> None:
    for module in MODULES:
        module.register(app, w)
