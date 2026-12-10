"""Testbed level A: can the lab bring this app up, use it and tear it down cleanly?

Steps (each one is recorded, a failure stops the later steps but never the teardown):
  bring_up   build + start + readiness + canaries (the same `target.up` as CVE targets)
  canaries   each planted token is read back from the container (`docker cp` for files, no
             shell needed; a data canary's own check command)
  smoke      the app's harmless smoke requests, through the probe on the lab network
  image      facts about the built image (OS, architecture, size)
  teardown   `target.down`, then nothing labelled with the run may be left behind

No PoC runs here; only the testbed app's own harmless requests reach the target.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

from ..testbed import TestbedApp
from . import target as lab_target
from .compose import Variant
from .shell import Shell

_STATUS = re.compile(r"HTTP/[\d.]+ (\d{3})")


class StepResult(BaseModel):
    name: str
    ok: bool
    seconds: float = 0.0
    detail: str = ""


class BringUpReport(BaseModel):
    app_id: str
    variant: str
    run_id: str
    ok: bool = False
    steps: list[StepResult] = Field(default_factory=list)
    image: str | None = None
    os: str | None = None
    arch: str | None = None
    size_mb: float | None = None
    ready_after_s: float | None = None


UpFn = Callable[..., lab_target.TargetHandle]
DownFn = Callable[[Shell, str], bool]


def check(
    shell: Shell,
    app: TestbedApp,
    variant: Variant,
    *,
    run_id: str,
    up: UpFn = lab_target.up,
    down: DownFn = lab_target.down,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> BringUpReport:
    report = BringUpReport(app_id=app.id, variant=variant, run_id=run_id)
    handle: lab_target.TargetHandle | None = None

    start = clock()
    try:
        handle = up(shell, app.plan(), variant, run_id=run_id, keep=True, sleep=sleep)
    except Exception as exc:  # noqa: BLE001 — any failure is a result, not a crash
        report.steps.append(_step("bring_up", False, start, clock, _short(exc)))
    else:
        report.ready_after_s = handle.ready_after_s
        report.steps.append(
            _step("bring_up", True, start, clock, f"{handle.image} at {handle.ip}:{handle.port}")
        )
        h = handle
        steps: list[tuple[str, Callable[[], str | None]]] = [
            ("canaries", lambda: _canaries(shell, h)),
            ("smoke", lambda: _smoke(shell, app, h, variant)),
            ("image", lambda: _image(shell, h, report)),
        ]
        for name, fn in steps:
            t = clock()
            try:
                problem = fn()
            except Exception as exc:  # noqa: BLE001
                problem = _short(exc)
            report.steps.append(_step(name, problem is None, t, clock, problem or ""))
            if problem is not None:
                break

    t = clock()
    report.steps.append(_teardown(shell, run_id, down, t, clock))
    report.ok = all(s.ok for s in report.steps)
    return report


def _canaries(shell: Shell, h: lab_target.TargetHandle) -> str | None:
    if not h.canaries:
        return "no canaries planted"
    for c in h.canaries:
        cid = c.container_id or h.container_id
        if c.kind == "file":
            res = shell.run(["docker", "cp", f"{cid}:{c.path}", "-"], timeout=30)
        elif c.check:
            res = shell.run(["docker", "exec", cid, *c.check], timeout=60)
        else:
            continue  # a command canary without a check: planting it succeeded
        if not res.ok or c.token not in res.stdout:
            return f"canary {c.name} not readable at {c.path}: {res.stderr.strip()[:200]}"
    return None


def _smoke(shell: Shell, app: TestbedApp, h: lab_target.TargetHandle, variant: str) -> str | None:
    probe = f"{h.network}-probe"
    for req in app.smoke:
        url = f"http://{h.ip}:{h.port}{req.path}"
        res = shell.run(
            ["docker", "exec", probe, "wget", "-S", "-q", "-O", "-", "-T", "5", url], timeout=20
        )
        m = _STATUS.search(res.stderr)
        status = int(m.group(1)) if m else None
        if status not in req.status:
            return f"GET {req.path}: status {status}, expected {req.status}"
        want = req.contains.replace("{variant}", variant)
        if want and want not in res.stdout:
            return f"GET {req.path}: body does not contain {want!r}: {res.stdout.strip()[:200]}"
    return None


def _image(shell: Shell, h: lab_target.TargetHandle, report: BringUpReport) -> str | None:
    res = shell.run(["docker", "image", "inspect", h.image], timeout=30)
    if not res.ok:
        return f"image {h.image} not found: {res.stderr.strip()[:200]}"
    info: dict[str, Any] = json.loads(res.stdout)[0]
    report.image = h.image
    report.os = info.get("Os")
    report.arch = info.get("Architecture")
    report.size_mb = round(int(info.get("Size", 0)) / 1e6, 1)
    if report.arch != "amd64":
        return f"image architecture is {report.arch}, the lab expects amd64"
    return None


def _teardown(
    shell: Shell, run_id: str, down: DownFn, t: float, clock: Callable[[], float]
) -> StepResult:
    try:
        down(shell, run_id)
    except Exception as exc:  # noqa: BLE001
        return _step("teardown", False, t, clock, _short(exc))
    flt = f"label=pyre.run={run_id}"
    left = [
        *shell.run(["docker", "ps", "-aq", "--filter", flt]).stdout.split(),
        *shell.run(["docker", "network", "ls", "-q", "--filter", flt]).stdout.split(),
    ]
    if left:
        return _step("teardown", False, t, clock, f"left behind: {' '.join(left)}")
    return _step("teardown", True, t, clock)


def _step(
    name: str, ok: bool, t: float, clock: Callable[[], float], detail: str = ""
) -> StepResult:
    return StepResult(name=name, ok=ok, seconds=round(clock() - t, 1), detail=detail)


def _short(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"[:400]
