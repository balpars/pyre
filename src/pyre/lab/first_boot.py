"""Saved first boot: targets that set themselves up for minutes do it once, not in every run.

GitLab configures itself and creates its database on its first start, which takes longer than the
rest of a run. The catalog names where that work ends up (`first_boot`). PYRE then

  1. starts the target once, the ordinary way, with no canary and no PoC, waits until its setup is
     finished, stops it cleanly and keeps those directories (`make`)
  2. gives every run its own copy of them (`mounts`), deleted with the run

so a run still gets a target nobody has touched, and nothing one PoC does reaches the next run.
The saved copy belongs to one image and one environment: when either changes, it is made again.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import time
from collections.abc import Callable
from pathlib import Path

from ..target_builder import TargetPlan, render_compose
from .compose import Variant
from .network import LabError, LabNetwork, _must
from .shell import CommandResult, Shell
from .target import (
    PROBE_IMAGE,
    WORK_ROOT,
    adopt_services,
    allocate_subnet,
    compose_up,
    stage_compose,
    wait_ready,
)

BOOT_ROOT = Path("/var/lib/pyre/first-boot")
COPY_DIR = "first-boot"  # in the run's work directory
STOP_TIMEOUT_S = 120


def mounts(
    shell: Shell,
    tp: TargetPlan,
    variant: Variant,
    *,
    workdir: Path,
    root: Path = BOOT_ROOT,
    work_root: Path = WORK_ROOT,
    sleep: Callable[[float], None] = time.sleep,
    say: Callable[[str], None] = lambda text: None,
) -> dict[str, dict[str, str]]:
    """This run's own copy of the saved first boot: {service: {host directory: path in it}}.
    Makes the saved copy when there is none yet. Empty when the catalog names no directories."""
    if tp.entry is None or tp.entry.first_boot is None:
        return {}
    _drop_left_copies(shell, work_root)
    saved = root / saved_name(shell, tp, variant)
    if not saved.is_dir():
        say(
            f"First start of the {variant} target: it sets itself up, which can take several "
            "minutes. PYRE keeps the result, so later runs start faster"
        )
        make(shell, tp, variant, saved=saved, work_root=work_root, sleep=sleep)
    copy = workdir / COPY_DIR
    copy.parent.mkdir(parents=True, exist_ok=True)
    drop(shell, workdir)
    try:
        _must(shell.run(["cp", "-a", str(saved), str(copy)], timeout=600), "first boot copy")
    except BaseException:
        drop(shell, workdir)
        raise
    return {
        service: {
            str(copy / service / str(i) / Path(path).name): path for i, path in enumerate(paths)
        }
        for service, paths in tp.entry.first_boot.data.items()
    }


def drop(shell: Shell, workdir: Path) -> None:
    """Delete the run's copy (hundreds of MB), after its target is gone."""
    shell.run(["rm", "-rf", str(workdir / COPY_DIR)], timeout=300)


def saved_name(shell: Shell, tp: TargetPlan, variant: Variant) -> str:
    """`<cve>-<variant>-<hash>`: the hash covers the image and everything that configures it."""
    assert tp.entry is not None
    rw = render_compose(tp, variant, network="lab", run_id="first-boot", subnet="10.89.0.0/24")
    payload = {
        "image": _image_id(shell, tp.variants[variant]),
        "compose": rw.compose,
        "files": rw.files,
        "paths": tp.entry.first_boot.data if tp.entry.first_boot else [],
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
    return f"{tp.cve_id.lower()}-{variant}-{digest[:16]}"


def _image_id(shell: Shell, image: str) -> str:
    inspect = ["docker", "image", "inspect", "-f", "{{.Id}}", image]
    res = shell.run(inspect)
    if not res.ok:
        shell.run(["docker", "pull", "-q", "--platform", "linux/amd64", image], timeout=1800)
        res = shell.run(inspect)
    # An image that is built here has no ID before its first build; its Dockerfile is hashed.
    return res.stdout.strip() if res.ok else ""


def make(
    shell: Shell,
    tp: TargetPlan,
    variant: Variant,
    *,
    saved: Path,
    work_root: Path = WORK_ROOT,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Start the target untouched, wait until it is ready, stop it and keep its data."""
    assert tp.entry is not None and tp.entry.first_boot is not None
    run_id = f"boot-{tp.cve_id.lower()}-{variant[:3]}-{secrets.token_hex(3)}"
    workdir = work_root / run_id
    subnet = allocate_subnet(shell)
    net = LabNetwork(
        shell,
        f"pyre-{run_id}",
        subnet=subnet,
        workdir=workdir / "net",
        labels={"pyre.run": run_id, "pyre.cve": tp.cve_id, "pyre.kind": "first-boot"},
        sleep=sleep,
    )
    tmp = saved.with_name(f"{saved.name}.part")
    shell.run(["rm", "-rf", str(tmp)], timeout=300)
    tmp.mkdir(parents=True)
    try:
        with net:
            staged = stage_compose(
                tp,
                variant,
                network=net.name,
                run_id=run_id,
                workdir=workdir,
                resolv=workdir / "net" / "resolv.conf",
                subnet=subnet,
            )
            base = ["docker", "compose", "-p", f"pyre-{run_id}", "-f", str(staged.path)]
            try:
                _must(compose_up(shell, base, sleep=sleep), "docker compose up")
                cid, deps = adopt_services(shell, net, base, staged)
                probe = net.run(
                    PROBE_IMAGE,
                    ["sleep", "3600"],
                    name="probe",
                    extra=["--platform", "linux/amd64"],
                )
                wait_ready(net, probe, net.ip_of(cid), tp, sleep=sleep)
                _wait_done(
                    shell, cid, tp.entry.first_boot.done_log, tp.entry.readiness.timeout_s, sleep
                )
                boxes = {staged.service: cid, **deps}
                # the target first, so its database is still there while it shuts down
                for box in boxes.values():
                    _must(
                        shell.run(
                            ["docker", "stop", "-t", str(STOP_TIMEOUT_S), box],
                            timeout=STOP_TIMEOUT_S + 30,
                        ),
                        "target stop",
                    )
                for service, paths in tp.entry.first_boot.data.items():
                    if service not in boxes:
                        raise LabError(f"first_boot: service '{service}' is not running")
                    for i, path in enumerate(paths):
                        dest = tmp / service / str(i)
                        dest.mkdir(parents=True)
                        _must(_copy_out(shell, boxes[service], path, dest), f"saving {path}")
            finally:
                shell.run([*base, "down", "-v"], timeout=180)
        # Whole or not at all: a run never sees a copy that was cut short.
        tmp.rename(saved)
    except BaseException:
        shell.run(["rm", "-rf", str(tmp)], timeout=300)
        raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    _drop_older(shell, saved)


def _copy_out(shell: Shell, cid: str, path: str, dest: Path) -> CommandResult:
    """`path` of a stopped container to `dest`/<its name>, with its owners: a database refuses files
    that are not its own. (`docker cp` straight to a directory makes everything root's.)"""
    script = 'set -o pipefail; docker cp "$1" - | tar -xp --same-owner --numeric-owner -C "$2"'
    return shell.run(["bash", "-c", script, "pyre", f"{cid}:{path}", str(dest)], timeout=600)


def _wait_done(
    shell: Shell, cid: str, line: str, timeout_s: float, sleep: Callable[[float], None]
) -> None:
    waited = 0.0
    while line:
        res = shell.run(["docker", "logs", cid], timeout=60)
        if line in res.stdout or line in res.stderr:
            return
        if waited >= timeout_s:
            raise LabError(f"the target's first setup did not finish within {timeout_s:.0f} s")
        sleep(5.0)
        waited += 5.0


def _drop_older(shell: Shell, saved: Path) -> None:
    """Copies of the same CVE and variant made from an earlier image or environment."""
    stem = re.compile(re.escape(saved.name.rsplit("-", 1)[0]) + r"-[0-9a-f]{16}")
    for d in saved.parent.iterdir():
        if d != saved and stem.fullmatch(d.name):
            shell.run(["rm", "-rf", str(d)], timeout=300)


def _drop_left_copies(shell: Shell, work_root: Path) -> None:
    """Copies whose run was killed before it could delete them. A target that is still up
    (`pyre target up`) keeps its own."""
    for copy in work_root.glob(f"*/{COPY_DIR}"):
        run = copy.parent.name
        res = shell.run(["docker", "ps", "-aq", "--filter", f"label=pyre.run={run}"])
        if res.ok and not res.stdout.strip():
            drop(shell, copy.parent)
