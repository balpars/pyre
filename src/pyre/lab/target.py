"""Target lifecycle in the lab: bring up → wait for readiness → plant canaries → tear down.

Contains no exploit. Only the catalog's benign readiness request is sent to the target.
Canaries are planted with `docker cp` (no shell needed in the target); a separate,
run-specific random token for each spot.

Persistent targets (`pyre target up`) are labelled with the run ID; `down` and `ls`
look at the labels, so teardown works even if the process dies.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from ..target_builder import Canary, TargetPlan, render_compose
from .compose import Variant, missing_files
from .network import CORE_LIMIT, LabError, LabNetwork, _must, cleanup_labeled
from .shell import CommandResult, Shell

# The musl build is statically linked: its busybox also runs when planted in a target with no
# libc (FROM scratch). The default (glibc) build needs /lib64/ld-linux-x86-64.so.2.
PROBE_IMAGE = "busybox:1.36.1-musl"
WORK_ROOT = Path("/var/lib/pyre/work")
SUBNET_POOL = ipaddress.ip_network("10.89.0.0/16")
_STATUS = re.compile(r"HTTP/[\d.]+ (\d{3})")
# The probe's requests to the target, as an ordinary client sends them: BusyBox wget sends no
# Accept header, and some servers answer such a request differently (Vite 4's history fallback
# serves index.html only to a request that has one; without it, `/` is a 404).
PROBE_WGET = ("wget", "--header", "Accept: */*")


class PlantedCanary(BaseModel):
    name: str
    path: str  # file: the path; data canaries: their location label
    token: str
    service: str | None = None  # a helper service; None = the target service
    container_id: str = ""  # where it was planted
    kind: Literal["file", "sql", "command"] = "file"
    check: list[str] = Field(default_factory=list)  # data canaries: prints the token back


class TargetHandle(BaseModel):
    run_id: str
    cve_id: str
    variant: Variant
    network: str
    subnet: str
    gateway_ip: str
    project: str
    container_id: str
    ip: str
    port: int
    image: str
    dependencies: dict[str, str] = Field(default_factory=dict)  # helper service -> IP
    canaries: list[PlantedCanary] = Field(default_factory=list)
    ready_after_s: float = 0.0
    notes: list[str] = Field(default_factory=list)


def new_target_run_id(cve_id: str, variant: str) -> str:
    return f"t{time.strftime('%Y%m%d%H%M%S')}-{cve_id.lower()}-{variant[:3]}-{secrets.token_hex(3)}"


def allocate_subnet(shell: Shell) -> str:
    """A /24 (10.89.x.0/24) that does not overlap any existing Docker network."""
    ids = shell.run(["docker", "network", "ls", "-q"]).stdout.split()
    used: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    if ids:
        fmt = "{{range .IPAM.Config}}{{.Subnet}} {{end}}"
        res = shell.run(["docker", "network", "inspect", "-f", fmt, *ids])
        for tok in res.stdout.split():
            try:
                used.add(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                continue
    for cand in SUBNET_POOL.subnets(new_prefix=24):
        if not any(cand.overlaps(u) for u in used):
            return str(cand)
    raise LabError("no free lab subnet left (10.89.0.0/16)")


class Staged(BaseModel):
    path: Path  # the rewritten compose file
    service: str  # the attacked service
    dependencies: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def stage_compose(
    tp: TargetPlan,
    variant: Variant,
    *,
    network: str,
    run_id: str,
    workdir: Path,
    resolv: Path,
    subnet: str | None = None,
    data: dict[str, dict[str, str]] | None = None,
) -> Staged:
    """Write compose and build context to disk. `data`: {service: {host directory:
    path in it}}, the run's copy of the saved first boot (`first_boot.mounts`)."""
    rw = render_compose(tp, variant, network=network, run_id=run_id, subnet=subnet)
    missing = missing_files(rw.compose, rw.files)
    if missing:
        raise LabError(f"files the environment mounts were not fetched: {', '.join(missing)}")
    for svc in rw.compose["services"].values():
        # Same rules as LabNetwork.run: DNS at the gateway, IPv6 off, no memory dumps on the host.
        svc.setdefault("volumes", []).append(f"{resolv}:/etc/resolv.conf:ro")
        svc["sysctls"] = {"net.ipv6.conf.all.disable_ipv6": "1"}
        svc["ulimits"] = {**(svc.get("ulimits") or {}), "core": CORE_LIMIT}
    for name, dirs in (data or {}).items():
        rw.compose["services"][name]["volumes"] += [f"{host}:{path}" for host, path in dirs.items()]
    ctx_dir = workdir / f"target-{variant}"
    if ctx_dir.exists():
        shutil.rmtree(ctx_dir)
    ctx_dir.mkdir(parents=True)
    for rel, text in rw.files.items():
        dest = ctx_dir / rel
        if not dest.resolve().is_relative_to(ctx_dir.resolve()):
            raise LabError(f"cannot write outside the build context: {rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    compose_path = ctx_dir / "docker-compose.pyre.yml"
    compose_path.write_text(yaml.safe_dump(rw.compose, sort_keys=False), encoding="utf-8")
    return Staged(
        path=compose_path, service=rw.service, dependencies=rw.dependencies, notes=rw.notes
    )


def adopt_services(
    shell: Shell, net: LabNetwork, base: list[str], staged: Staged
) -> tuple[str, dict[str, str]]:
    """After `compose up`: route every running service through the gateway (and tear it down
    with the network). Returns the target's container ID and {helper service: container ID};
    a one-shot helper that has already finished (a database init) is left out."""
    cid = _must(shell.run([*base, "ps", "-q", staged.service]), "docker compose ps")
    if not cid:
        raise LabError("target container not found")
    net.adopt(cid)
    deps: dict[str, str] = {}
    for name in staged.dependencies:
        dcid = shell.run([*base, "ps", "-q", name]).stdout.strip()
        if not dcid:
            continue
        try:
            net.adopt(dcid)
        except LabError:
            if is_running(shell, dcid):
                raise
            continue  # finished between `ps` and the route change
        deps[name] = dcid
    return cid, deps


def is_running(shell: Shell, cid: str) -> bool:
    return (
        shell.run(["docker", "inspect", "-f", "{{.State.Running}}", cid]).stdout.strip() == "true"
    )


def compose_up(
    shell: Shell, base: list[str], *, sleep: Callable[[float], None] = time.sleep
) -> CommandResult:
    """`docker compose up -d --build`, retried once on the containerd snapshot race.

    Rebuilding the same tag again and again sometimes makes container creation fail with
    "NotFound: parent snapshot" (about 2 in 250 testbed runs); a second try succeeds.
    """
    res = shell.run([*base, "up", "-d", "--build"], timeout=1200)
    if not res.ok and "parent snapshot" in res.stdout + res.stderr:
        sleep(2.0)
        res = shell.run([*base, "up", "-d", "--build"], timeout=1200)
    return res


# The database client, logged in with the credentials the official images take from their
# environment. "$1" = database, "$2" = statement: passed as arguments, never pasted into a script.
_SQL_CLIENT = {
    "mysql": (
        'pw="${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"; '
        'cli="$(command -v mysql || command -v mariadb)"; '
        'exec "$cli" -uroot ${pw:+"-p$pw"} --batch --skip-column-names "$1" -e "$2"'
    ),
    "postgres": (
        'exec psql -v ON_ERROR_STOP=1 -At -U "${POSTGRES_USER:-postgres}" -d "$1" -c "$2"'
    ),
}


def canary_commands(spot: Canary, token: str) -> tuple[list[str], list[str]]:
    """(plant, check) argv for a data canary: `docker exec` runs them in its container; `check`
    prints the token when it is in place."""

    def fill(text: str) -> str:
        return text.replace("{canary}", token).replace("{name}", spot.name)

    if spot.kind == "sql":
        assert spot.engine is not None
        client = _SQL_CLIENT[spot.engine]
        return (
            ["sh", "-c", client, "pyre", spot.database, fill(spot.statement)],
            ["sh", "-c", client, "pyre", spot.database, fill(spot.query)],
        )
    if spot.kind == "command":
        return [fill(a) for a in spot.command], [fill(a) for a in spot.check]
    raise ValueError(f"canary {spot.name}: {spot.kind} is not planted by a command")


def plant_canaries(
    shell: Shell,
    cid: str,
    tp: TargetPlan,
    staging: Path,
    helpers: dict[str, str] | None = None,
    *,
    sleep: Callable[[float], None] = time.sleep,
    wait_s: float = 90.0,
) -> list[PlantedCanary]:
    """A run-specific token at each catalog spot: in the target service, or in the helper the
    spot names (`service`, e.g. the php-fpm container behind nginx). `helpers`: service -> ID.

    File canaries are copied in; data canaries (a database row, an application record) are
    planted by a command in the container, retried for `wait_s` while the database starts,
    and read back before the run goes on."""
    assert tp.entry is not None
    planted: list[PlantedCanary] = []
    if staging.exists():
        shutil.rmtree(staging)
    by_container: dict[str, Path] = {}
    for spot in tp.entry.canaries:
        service = None if spot.service in (None, tp.entry.service) else spot.service
        dest = cid if service is None else (helpers or {}).get(service)
        if dest is None:
            raise LabError(f"canary {spot.name}: service '{service}' is not running")
        token = f"PYRE-CANARY-{secrets.token_hex(8)}"
        if spot.kind != "file":
            check = _plant_data(shell, dest, spot, token, sleep=sleep, wait_s=wait_s)
            planted.append(
                PlantedCanary(
                    name=spot.name,
                    path=spot.location,
                    token=token,
                    service=service,
                    container_id=dest,
                    kind=spot.kind,
                    check=check,
                )
            )
            continue
        root = by_container.setdefault(dest, staging / (service or "target"))
        rel = spot.path.lstrip("/")
        local = root / rel
        if not local.resolve().is_relative_to(root.resolve()):
            raise LabError(f"invalid canary path: {spot.path}")
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text(spot.content.replace("{canary}", token), encoding="utf-8")
        local.chmod(0o644)
        for parent in local.relative_to(root).parents:
            if str(parent) != ".":
                (root / parent).chmod(0o755)
        planted.append(
            PlantedCanary(
                name=spot.name, path=spot.path, token=token, service=service, container_id=dest
            )
        )
    for dest, root in by_container.items():
        _must(shell.run(["docker", "cp", f"{root}/.", f"{dest}:/"]), "canary copy")
    return planted


def _plant_data(
    shell: Shell,
    cid: str,
    spot: Canary,
    token: str,
    *,
    sleep: Callable[[float], None],
    wait_s: float,
) -> list[str]:
    plant, check = canary_commands(spot, token)
    waited, last = 0.0, ""
    while True:
        res = shell.run(["docker", "exec", cid, *plant], timeout=60)
        if res.ok:
            break
        last = (res.stderr or res.stdout).strip()[-300:]
        if waited >= wait_s:
            raise LabError(f"canary {spot.name}: planting failed: {last}")
        sleep(3.0)
        waited += 3.0
    if check:
        res = shell.run(["docker", "exec", cid, *check], timeout=60)
        if token not in res.stdout:
            got = (res.stderr or res.stdout).strip()[-300:]
            raise LabError(f"canary {spot.name}: not readable after planting: {got}")
    return check


def wait_ready(
    net: LabNetwork,
    probe: str,
    ip: str,
    tp: TargetPlan,
    *,
    sleep: Callable[[float], None],
    clock: Callable[[], float] = time.monotonic,
) -> float:
    """The catalog's benign readiness request. Returns: elapsed time (s)."""
    assert tp.entry is not None
    rd = tp.entry.readiness
    port = tp.entry.port
    start = clock()
    last = ""
    while clock() - start < rd.timeout_s:
        if rd.kind == "tcp":
            res = net.exec(probe, ["nc", "-z", "-w", "2", ip, str(port)], timeout=10)
            if res.ok:
                return clock() - start
            last = res.stderr
        else:
            url = f"http://{ip}:{port}{rd.path}"
            res = net.exec(
                probe, [*PROBE_WGET, "-S", "-q", "-O", "/dev/null", "-T", "3", url], timeout=10
            )
            m = _STATUS.search(res.stderr)
            if m and int(m.group(1)) in rd.expect_status:
                return clock() - start
            last = (res.stderr or res.stdout).strip()[-200:]
        sleep(2.0)
    raise LabError(f"target not ready within {rd.timeout_s:.0f} s: {last}")


def wait_setup_done(
    shell: Shell, cid: str, tp: TargetPlan, *, sleep: Callable[[float], None] = time.sleep
) -> None:
    """Wait for the catalog's "setup finished" line. GitLab answers requests while it is still
    running setup commands, on every start; inside the measured window they look like commands an
    exploit ran."""
    assert tp.entry is not None
    line = tp.entry.first_boot.done_log if tp.entry.first_boot else ""
    waited, timeout_s = 0.0, tp.entry.readiness.timeout_s
    while line:
        res = shell.run(["docker", "logs", cid], timeout=60)
        if line in res.stdout or line in res.stderr:
            return
        if waited >= timeout_s:
            raise LabError(f"the target's setup did not finish within {timeout_s:.0f} s")
        sleep(2.0)
        waited += 2.0


def up(
    shell: Shell,
    tp: TargetPlan,
    variant: Variant,
    *,
    run_id: str,
    work_root: Path = WORK_ROOT,
    sleep: Callable[[float], None] = time.sleep,
    keep: bool = False,
) -> TargetHandle:
    """Bring up the target, wait for it to be ready, plant the canaries.

    With `keep=False`, everything is torn down when done (successful or not) and
    only the result is returned — a lifecycle check. `keep=True` is a persistent target.
    """
    from . import first_boot  # it brings targets up with this module's helpers

    if tp.entry is None:
        raise LabError(f"{tp.cve_id}: no catalog entry")
    workdir = work_root / run_id
    data = first_boot.mounts(shell, tp, variant, workdir=workdir, work_root=work_root, sleep=sleep)
    labels = {"pyre.run": run_id, "pyre.cve": tp.cve_id, "pyre.kind": "target"}
    subnet = allocate_subnet(shell)
    net = LabNetwork(
        shell, f"pyre-{run_id}", subnet=subnet, workdir=workdir / "net", labels=labels, sleep=sleep
    )
    project = re.sub(r"[^a-z0-9_-]", "", f"pyre-{run_id}".lower())
    with net:
        staged = stage_compose(
            tp,
            variant,
            network=net.name,
            run_id=run_id,
            workdir=workdir,
            resolv=workdir / "net" / "resolv.conf",
            subnet=subnet,
            data=data,
        )
        compose_path = staged.path
        try:
            base = ["docker", "compose", "-p", project, "-f", str(compose_path)]
            _must(compose_up(shell, base, sleep=sleep), "docker compose up")
            cid, deps = adopt_services(shell, net, base, staged)
            ip = net.ip_of(cid)
            probe = net.run(
                PROBE_IMAGE, ["sleep", "3600"], name="probe", extra=["--platform", "linux/amd64"]
            )
            ready = wait_ready(net, probe, ip, tp, sleep=sleep)
            wait_setup_done(shell, cid, tp, sleep=sleep)
            canaries = plant_canaries(shell, cid, tp, workdir / "canary-staging", deps, sleep=sleep)
            handle = TargetHandle(
                run_id=run_id,
                cve_id=tp.cve_id,
                variant=variant,
                network=net.name,
                subnet=subnet,
                gateway_ip=net.gateway_ip,
                project=project,
                container_id=cid,
                ip=ip,
                port=tp.entry.port,
                image=tp.variants[variant],
                dependencies={n: net.ip_of(c) for n, c in deps.items()},
                canaries=canaries,
                ready_after_s=round(ready, 1),
                notes=staged.notes,
            )
            (workdir / "target.json").write_text(handle.model_dump_json(indent=1))
        except BaseException:
            shell.run(
                ["docker", "compose", "-p", project, "-f", str(compose_path), "down", "-v"],
                timeout=120,
            )
            first_boot.drop(shell, workdir)
            raise
        if keep:
            net.detach()
        else:
            shell.run(
                ["docker", "compose", "-p", project, "-f", str(compose_path), "down", "-v"],
                timeout=120,
            )
            first_boot.drop(shell, workdir)
    return handle


def down(shell: Shell, run_id: str, *, work_root: Path = WORK_ROOT) -> bool:
    """Teardown by label: containers, network, work directory. True if anything was removed."""
    if not re.fullmatch(r"[a-z0-9-]+", run_id):
        raise LabError(f"invalid target ID: {run_id!r}")
    before = shell.run(["docker", "ps", "-aq", "--filter", f"label=pyre.run={run_id}"]).stdout
    cleanup_labeled(shell, f"pyre.run={run_id}")
    workdir = work_root / run_id
    existed = workdir.exists()
    if existed:
        shutil.rmtree(workdir, ignore_errors=True)
    return bool(before.strip()) or existed


def list_targets(shell: Shell) -> list[dict[str, Any]]:
    """Persistent targets that are up (label: pyre.role=target; gateway and probe excluded)."""
    fmt = '{{.ID}}\t{{.Label "pyre.run"}}\t{{.Label "pyre.cve"}}\t{{.Label "pyre.variant"}}\t{{.Status}}'
    res = shell.run(["docker", "ps", "--filter", "label=pyre.role=target", "--format", fmt])
    out = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 5 and parts[3]:
            out.append(
                dict(zip(("id", "run_id", "cve_id", "variant", "status"), parts, strict=True))
            )
    return out


def load_handle(run_id: str, *, work_root: Path = WORK_ROOT) -> TargetHandle | None:
    path = work_root / run_id / "target.json"
    try:
        return TargetHandle.model_validate(json.loads(path.read_text()))
    except (OSError, ValueError):
        return None
