"""CTF lab, the lab part: stage a challenge package, prove its solve, run machines for players.

A challenge lives under its source run (`runs/<run>/ctf/<challenge>/`), so the run export brings
it to the web host with everything else. Each package is a plain compose project:

- `build`: from a run with a validated clean check, render the package, then prove it: bring the
  vulnerable machine up from the package itself and run the solve (the flag must come back), and
  the same with the patched build (it must not). Torn down afterwards.
- `up` / `down` / `machines`: a machine for players, published on the lab's 127.0.0.1 only; the
  web reaches it through an ssh tunnel. Machines carry the `pyre.ctf` label.

The solve is PYRE's own script (the clean check's request), run on the lab host against
127.0.0.1. Nothing from the PoC runs here.
"""

from __future__ import annotations

import http.client
import re
import shutil
import socket
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from ..clean_check import CleanCheck
from ..ctf import (
    CHALLENGE_FILE,
    CTF_DIR,
    FLAG_RE,
    Challenge,
    CtfError,
    SolveRun,
    challenge_yaml,
    check_id,
    make_challenge,
    package_compose,
    readme,
    solve_script,
    writeup,
)
from ..runstore import RunStore
from ..target_builder import TargetPlan, render_compose
from .clean_run import CLEAN_DIR
from .compose import Variant
from .shell import Shell

Progress = Callable[[str], None]
PORT_RANGE = range(18080, 18180)
_COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}


def _quiet(_line: str) -> None:
    pass


class Machine(BaseModel):
    id: str
    port: int | None
    status: str


def challenge_dir(store: RunStore, run_id: str, cid: str) -> Path:
    return store.run_dir(run_id) / CTF_DIR / check_id(cid)


def find(store: RunStore, cid: str) -> Path:
    """The package directory of a challenge, whichever run it came from."""
    check_id(cid)
    for path in sorted(store.root.glob(f"*/{CTF_DIR}/{cid}/{CHALLENGE_FILE}")):
        return path.parent
    raise CtfError(f"no such challenge: {cid}")


def load(pkg: Path) -> Challenge:
    return Challenge.model_validate_json((pkg / CHALLENGE_FILE).read_text(encoding="utf-8"))


def save(ch: Challenge, pkg: Path) -> None:
    (pkg / CHALLENGE_FILE).write_text(ch.model_dump_json(indent=2), encoding="utf-8")
    (pkg / "challenge.yaml").write_text(challenge_yaml(ch), encoding="utf-8")


def stage(tp: TargetPlan, variant: Variant, ch: Challenge, dest: Path) -> Path:
    """Compose file, build context and flag for one variant of the target. Returns the compose."""
    if tp.env is not None and len(tp.env.compose.get("services") or {}) > 1:
        raise CtfError("a target with helper services cannot be packaged as a challenge yet")
    rw = render_compose(tp, variant, network="pyre-ctf", run_id=ch.id)
    dest.mkdir(parents=True, exist_ok=True)
    build_dir = None
    if rw.files:
        build_dir = "./target"
        ctx = dest / "target"
        if ctx.exists():
            shutil.rmtree(ctx)
        for rel, text in rw.files.items():
            if Path(rel).name in _COMPOSE_NAMES:
                continue  # the environment's own compose file: the package has its own
            out = ctx / rel
            if not out.resolve().is_relative_to(ctx.resolve()):
                raise CtfError(f"cannot write outside the build context: {rel}")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
    flag = dest / "flag.txt"
    flag.write_text(ch.flag + "\n", encoding="utf-8")
    flag.chmod(0o644)
    compose = dest / "docker-compose.yml"
    compose.write_text(
        package_compose(rw.service, rw.compose["services"][rw.service], challenge=ch,
                        build_dir=build_dir),
        encoding="utf-8",
    )  # fmt: skip
    return compose


def project(cid: str, variant: str = "play") -> str:
    return re.sub(r"[^a-z0-9_-]", "", f"pyre-ctf-{cid}-{variant}".lower())


def _compose(compose: Path, proj: str, port: int) -> list[str]:
    return ["env", f"PYRE_CTF_PORT={port}", "docker", "compose", "-p", proj, "-f", str(compose)]


def free_port(used: frozenset[int] = frozenset()) -> int:
    for port in PORT_RANGE:
        if port in used:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise CtfError(f"no free port in {PORT_RANGE.start}-{PORT_RANGE.stop - 1}")


def wait_ready(
    tp: TargetPlan,
    port: int,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> float:
    """The catalog's benign readiness request against the published port."""
    assert tp.entry is not None
    rd = tp.entry.readiness
    start, last = clock(), ""
    while clock() - start < rd.timeout_s:
        try:
            if rd.kind == "tcp":
                with socket.create_connection(("127.0.0.1", port), timeout=3):
                    return clock() - start
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", rd.path)
            status = conn.getresponse().status
            conn.close()
            if status in rd.expect_status:
                return clock() - start
            last = f"status {status}"
        except OSError as exc:
            last = str(exc)
        sleep(2.0)
    raise CtfError(f"the machine was not ready within {rd.timeout_s:.0f} s: {last}")


def run_solve(shell: Shell, script: Path, port: int) -> tuple[str | None, str]:
    res = shell.run(["python3", str(script), "127.0.0.1", str(port)], timeout=60)
    found = re.search(FLAG_RE, res.stdout)
    return (found.group() if found else None), (res.stdout + res.stderr).strip()[-300:]


def prove(
    shell: Shell,
    tp: TargetPlan,
    ch: Challenge,
    pkg: Path,
    variant: Variant,
    *,
    progress: Progress = _quiet,
    sleep: Callable[[float], None] = time.sleep,
) -> SolveRun:
    """Bring the variant up from a package, run the solve, tear it down."""
    started = time.monotonic()
    tmp = None
    if variant == "vulnerable":
        compose = pkg / "docker-compose.yml"
    else:
        tmp = pkg / f".check-{variant}"
        compose = stage(tp, variant, ch, tmp)
    proj = project(ch.id, f"check-{variant[:3]}")
    port = free_port()
    base = _compose(compose, proj, port)
    progress(f"Bringing up the {variant} machine on 127.0.0.1:{port}…")
    try:
        up = shell.run([*base, "up", "-d", "--build"], timeout=1200)
        if not up.ok:
            return SolveRun(variant=variant, flag_found=None, detail=up.stderr.strip()[-300:])
        try:
            wait_ready(tp, port, sleep=sleep)
        except CtfError as exc:
            return SolveRun(variant=variant, flag_found=None, detail=str(exc))
        flag, out = run_solve(shell, pkg / "solve" / "solve.py", port)
        found = flag == ch.flag
        progress(f"  {variant}: solve {'got the flag' if found else 'found no flag'}")
        return SolveRun(
            variant=variant,
            flag_found=found,
            detail=out,
            seconds=round(time.monotonic() - started, 1),
        )
    finally:
        shell.run([*base, "down", "-v", "--remove-orphans"], timeout=300)
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def build(
    run_id: str,
    store: RunStore,
    tp: TargetPlan,
    shell: Shell,
    *,
    flag_path: str | None = None,
    progress: Progress = _quiet,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[Challenge, Path]:
    """A challenge from a run with a validated clean check, proven in the lab."""
    path = store.run_dir(run_id) / CLEAN_DIR / "check.json"
    if not path.is_file():
        raise CtfError(f"run {run_id} has no clean check yet")
    check = CleanCheck.model_validate_json(path.read_text(encoding="utf-8"))
    if tp.entry is None:
        raise CtfError(f"{tp.cve_id}: no catalog entry")
    kwargs: dict[str, Any] = {"flag_path": flag_path} if flag_path else {}
    ch = make_challenge(
        check,
        service=tp.entry.service or "web",
        image=tp.variants["vulnerable"],
        patched_image=tp.variants.get("patched"),
        port=tp.entry.port,
        **kwargs,
    )
    pkg = challenge_dir(store, run_id, ch.id)
    progress(f"Challenge {ch.id}: flag in {ch.flag_path}, solve from clean check {ch.check_id}.")
    stage(tp, "vulnerable", ch, pkg)
    (pkg / "solve").mkdir(exist_ok=True)
    (pkg / "solve" / "solve.py").write_text(solve_script(ch), encoding="utf-8")
    (pkg / "README.md").write_text(readme(ch), encoding="utf-8")
    save(ch, pkg)
    runs = [prove(shell, tp, ch, pkg, "vulnerable", progress=progress, sleep=sleep)]
    if "patched" in tp.variants:
        runs.append(prove(shell, tp, ch, pkg, "patched", progress=progress, sleep=sleep))
    ch = ch.model_copy(update={"validation": runs})
    (pkg / "solve" / "WRITEUP.md").write_text(writeup(ch, check), encoding="utf-8")
    save(ch, pkg)
    progress(f"Challenge {ch.id}: {'validated' if ch.validated else 'NOT validated'}.")
    return ch, pkg


# ---------- machines for players ----------


def machines(shell: Shell) -> list[Machine]:
    fmt = '{{.Label "pyre.ctf"}}\t{{.Label "com.docker.compose.project"}}\t{{.Ports}}\t{{.Status}}'
    res = shell.run(["docker", "ps", "--filter", "label=pyre.ctf", "--format", fmt])
    out = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[1].endswith("-play"):
            continue  # proof runs are not player machines
        m = re.search(r"127\.0\.0\.1:(\d+)->", parts[2])
        out.append(Machine(id=parts[0], port=int(m.group(1)) if m else None, status=parts[3]))
    return out


def up(
    shell: Shell,
    store: RunStore,
    tp: TargetPlan,
    cid: str,
    port: int,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> Machine:
    if port not in PORT_RANGE:
        raise CtfError(f"port must be in {PORT_RANGE.start}-{PORT_RANGE.stop - 1}")
    pkg = find(store, cid)
    base = _compose(pkg / "docker-compose.yml", project(cid), port)
    res = shell.run([*base, "up", "-d", "--build"], timeout=1200)
    if not res.ok:
        raise CtfError(f"docker compose up failed: {res.stderr.strip()[-300:]}")
    wait_ready(tp, port, sleep=sleep)
    return Machine(id=cid, port=port, status="up")


def down(shell: Shell, store: RunStore, cid: str) -> bool:
    pkg = find(store, cid)
    base = ["docker", "compose", "-p", project(cid), "-f", str(pkg / "docker-compose.yml")]
    return shell.run([*base, "down", "-v", "--remove-orphans"], timeout=300).ok
