"""`pyre doctor`: proves end to end that the lab is ready for real detonation.

Each check returns a `CheckResult`; with `--json` the report is ready for the web. The report
also carries the isolation check (`isolation.py`): whether the lab is a safe place for hostile
PoCs. It warns and never changes `ok`, which is about the sensors. Checks create
their own resources with the `pyre.doctor=1` label and clean them up at the start and end. If a
check raises an exception it is reported as FAIL and the following checks still run.
"""

from __future__ import annotations

import secrets
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from functools import partial
from pathlib import Path

from pydantic import BaseModel, computed_field

from . import tetragon
from .isolation import IsolationReport, run_isolation
from .network import LabError, LabNetwork, cleanup_labeled
from .shell import Shell

LAB_MARKER = Path("/etc/pyre-lab")
TETRAGON_LOG = Path("/var/log/pyre/tetragon/tetragon.log")
DOCTOR_LABEL = "pyre.doctor"
PROBE_IMAGE = "busybox:1.36.1-musl"  # static; see lab/target.py
EMPTY_IMAGE = "pyre-doctor-empty"  # no files at all, like FROM scratch
TARGET_IMAGE = "vulhub/httpd:2.4.49"
SINKHOLE_IP = "203.0.113.5"
SINKHOLE_PORT = 80
DOCTOR_SUBNET = "10.88.250.0/24"


class CheckStatus(str, Enum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"


class CheckResult(BaseModel):
    name: str
    status: CheckStatus
    detail: str
    seconds: float = 0.0


class DoctorReport(BaseModel):
    lab: bool
    checks: list[CheckResult]
    isolation: IsolationReport | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def ok(self) -> bool:
        return self.lab and all(c.status is not CheckStatus.FAIL for c in self.checks)


Outcome = tuple[CheckStatus, str]


@dataclass
class _Ctx:
    shell: Shell
    sleep: Callable[[float], None]
    token: Callable[[], str]
    workdir: Path
    tetragon_log: Path = TETRAGON_LOG
    notes: dict[str, str] = field(default_factory=dict)

    def docker(self, *args: str, timeout: float = 60.0) -> tuple[bool, str]:
        res = self.shell.run(["docker", *args], timeout=timeout)
        return res.ok, (res.stdout if res.ok else res.stderr).strip()

    def poll(self, fn: Callable[[], bool], *, attempts: int = 40, interval: float = 0.25) -> bool:
        for _ in range(attempts):
            if fn():
                return True
            self.sleep(interval)
        return False

    def tetragon_since(self, cur: tetragon.LogCursor) -> list[tetragon.TetragonEvent]:
        return tetragon.read_events(tetragon.read_since(self.shell, cur))


# -- single checks ------------------------------------------------------------


def _kernel_btf(ctx: _Ctx) -> Outcome:
    if ctx.shell.file_size(Path("/sys/kernel/btf/vmlinux")):
        return CheckStatus.OK, "/sys/kernel/btf/vmlinux present"
    return CheckStatus.FAIL, "no BTF, so Tetragon cannot run"


COPY_FAIL_CVE = "CVE-2026-31431"
COPY_FAIL_MODULE = "algif_aead"


def _copy_fail_guard(ctx: _Ctx) -> Outcome:
    """Copy Fail (CVE-2026-31431): an unprivileged process anywhere on this kernel, including inside a
    researcher or target container, can write to the page cache of files it may only read and so
    become root on the lab VM. A trojanized PoC could carry it. The lab kernel must either have the
    fix or refuse to load `algif_aead` (lab/bootstrap.sh blocks it; Copy Fail itself is tested in a
    microVM with its own kernel, never on this one)."""
    release = ctx.shell.run(["uname", "-r"]).stdout.strip() or "?"
    config = ctx.shell.run(["modprobe", "--showconfig"]).stdout
    blocked = any(
        line.split()[:2] in (["install", COPY_FAIL_MODULE], ["blacklist", COPY_FAIL_MODULE])
        and (line.startswith("blacklist") or line.split()[-1] in ("/bin/false", "/bin/true"))
        for line in config.splitlines()
    )
    loaded = any(
        line.split()[:1] == [COPY_FAIL_MODULE]
        for line in (ctx.shell.read_text(Path("/proc/modules")) or "").splitlines()
    )
    changelogs = f"/usr/share/doc/linux-*-{release}/changelog.Debian.gz"
    fixed = ctx.shell.run(
        ["sh", "-c", f"zgrep -l -- {COPY_FAIL_CVE} {changelogs} 2>/dev/null | head -1"]
    ).stdout.strip()
    parts = [f"kernel {release}"]
    if fixed:
        parts.append(f"{COPY_FAIL_CVE} fixed (distro changelog)")
    if blocked:
        parts.append(f"{COPY_FAIL_MODULE} blocked by modprobe")
    if loaded:
        parts.append(f"{COPY_FAIL_MODULE} is LOADED")
    detail = "; ".join(parts)
    if fixed or (blocked and not loaded):
        return CheckStatus.OK, detail
    return CheckStatus.FAIL, (
        f"{detail}. No sign of the {COPY_FAIL_CVE} fix and {COPY_FAIL_MODULE} can be loaded: "
        "containers could reach the bug (sudo lab/bootstrap.sh blocks the module)"
    )


def _docker_rootful(ctx: _Ctx) -> Outcome:
    ok, out = ctx.docker("info", "--format", "{{.ServerVersion}} {{json .SecurityOptions}}")
    if not ok:
        return CheckStatus.FAIL, f"cannot reach docker: {out[:200]}"
    if "rootless" in out:
        return CheckStatus.FAIL, "rootless docker, but Tetragon's mapping needs rootful"
    return CheckStatus.OK, f"docker {out.split()[0]} rootful"


def _tetragon_running(ctx: _Ctx) -> Outcome:
    ok, out = ctx.docker("inspect", "-f", "{{.State.Running}} {{.Config.Image}}", "tetragon")
    if not ok or not out.startswith("true"):
        return CheckStatus.FAIL, "tetragon container not running (sudo lab/bootstrap.sh)"
    if ctx.shell.file_size(ctx.tetragon_log) is None:
        return CheckStatus.FAIL, f"no export file: {ctx.tetragon_log}"
    res = ctx.shell.run(["docker", "exec", "tetragon", "tetra", "tracingpolicy", "list"])
    if "pyre-connect" not in res.stdout:
        return CheckStatus.FAIL, "pyre-connect policy not loaded"
    return CheckStatus.OK, f"{out.split()[1]}, pyre-connect loaded"


def _tetragon_exec_mapping(ctx: _Ctx) -> Outcome:
    marker = f"pyre-doctor-exec-{ctx.token()}"
    cur = tetragon.log_cursor(ctx.shell, ctx.tetragon_log)
    ok, cid = ctx.docker(
        "run", "-d", "--label", f"{DOCTOR_LABEL}=1", PROBE_IMAGE, "sh", "-c", f"echo {marker}"
    )
    if not ok:
        return CheckStatus.FAIL, f"probe container did not start: {cid[:200]}"
    found: list[tetragon.TetragonEvent] = []

    def seen() -> bool:
        ev = tetragon.find_exec(ctx.tetragon_since(cur), cid, marker)
        if ev is not None:
            found.append(ev)
        return ev is not None

    hit = ctx.poll(seen)
    ctx.docker("rm", "-f", cid)
    if not hit:
        return CheckStatus.FAIL, f"exec event not mapped to container {cid[:12]}"
    binary = found[0]["process_exec"]["process"].get("binary")
    return CheckStatus.OK, f"{binary} → container {cid[:12]} (process.docker 31-char prefix)"


def _br_netfilter(ctx: _Ctx) -> Outcome:
    val = ctx.shell.read_text(Path("/proc/sys/net/bridge/bridge-nf-call-iptables"))
    if val is None:
        return CheckStatus.OK, "br_netfilter not loaded (pcap addresses are not rewritten)"
    if val.strip() == "1":
        return CheckStatus.WARN, "bridge traffic goes through iptables, capture pcap on the veth"
    return CheckStatus.OK, f"bridge-nf-call-iptables={val.strip()}"


def _iptables_backend(ctx: _Ctx) -> Outcome:
    res = ctx.shell.run(["iptables", "-V"])
    if not res.ok:
        return CheckStatus.WARN, "no iptables (the gateway only uses it in its own namespace)"
    return CheckStatus.OK, res.stdout.strip()


def _docker_diff(ctx: _Ctx) -> Outcome:
    path = f"/tmp/pyre-doctor-diff-{ctx.token()}"
    ok, cid = ctx.docker(
        "run", "-d", "--label", f"{DOCTOR_LABEL}=1", PROBE_IMAGE, "sh", "-c", f"echo x > {path}"
    )
    if not ok:
        return CheckStatus.FAIL, f"probe container did not start: {cid[:200]}"
    ctx.docker("wait", cid, timeout=30)
    ok, diff = ctx.docker("diff", cid)
    ctx.docker("rm", "-f", cid)
    if ok and f"A {path}" in diff.splitlines():
        return CheckStatus.OK, f"docker diff saw the added file ({path})"
    return CheckStatus.FAIL, f"docker diff did not show the added file: {diff[:200]!r}"


def _sensor_busybox_static(ctx: _Ctx) -> Outcome:
    # The runner plants the probe's busybox in targets without a shell. Do the same in a container
    # with an empty root: a dynamically linked build cannot start there (no loader). The exit code
    # is what counts — under Rosetta the kernel exec succeeds and only the binary itself fails.
    label = ["--label", f"{DOCTOR_LABEL}=1", "--platform", "linux/amd64"]
    local = ctx.workdir / "busybox"
    ok, probe = ctx.docker("create", *label, PROBE_IMAGE, "true")
    if not ok:
        return CheckStatus.FAIL, f"probe container was not created: {probe[-200:]}"
    copied, out = ctx.docker("cp", f"{probe}:/bin/busybox", str(local))
    ctx.docker("rm", "-f", probe)
    if not copied:
        return CheckStatus.FAIL, f"busybox was not copied out of the probe: {out[-200:]}"
    imported = ctx.shell.run(
        [
            "sh",
            "-c",
            f"tar -cf - -T /dev/null | docker import --platform linux/amd64 - {EMPTY_IMAGE}",
        ]
    )
    if not imported.ok:
        return CheckStatus.FAIL, f"empty image was not created: {imported.stderr[-200:]}"
    try:
        ok, cid = ctx.docker("create", *label, EMPTY_IMAGE, "/busybox", "true")
        if not ok:
            return CheckStatus.FAIL, f"empty container was not created: {cid[-200:]}"
        ctx.docker("cp", str(local), f"{cid}:/busybox")
        ran, out = ctx.docker("start", "-a", cid)
        ctx.docker("rm", "-f", cid)
    finally:
        ctx.docker("rmi", EMPTY_IMAGE)
    if ran:
        return CheckStatus.OK, f"{PROBE_IMAGE} busybox runs in an empty root (static)"
    return CheckStatus.FAIL, f"probe busybox does not run without a libc: {out[-200:]}"


def _rosetta_argv(ctx: _Ctx) -> Outcome:
    arch = ctx.shell.machine()
    if arch in ("x86_64", "AMD64"):
        return CheckStatus.SKIP, "x86_64: no Rosetta, amd64 images run natively"
    marker = f"pyre-doctor-rosetta-{ctx.token()}"
    cur = tetragon.log_cursor(ctx.shell, ctx.tetragon_log)
    ok, cid = ctx.docker(
        "run",
        "-d",
        "--platform",
        "linux/amd64",
        "--label",
        f"{DOCTOR_LABEL}=1",
        PROBE_IMAGE,
        "sh",
        "-c",
        f"echo {marker}",
    )
    if not ok:
        return CheckStatus.FAIL, f"amd64 container did not start ({arch}): {cid[:200]}"
    found: list[tetragon.TetragonEvent] = []

    def seen() -> bool:
        ev = tetragon.find_exec(ctx.tetragon_since(cur), cid, marker)
        if ev is not None:
            found.append(ev)
        return ev is not None

    hit = ctx.poll(seen)
    ctx.docker("rm", "-f", cid)
    if not hit:
        return CheckStatus.FAIL, "no amd64 exec event seen"
    proc = found[0]["process_exec"]["process"]
    return CheckStatus.OK, f"{arch}: binary={proc.get('binary')} args={proc.get('arguments')!r}"


# -- network scenario: gateway + pcap + Tetragon connect + target image -----

NETWORK_CHECKS = (
    "gateway_egress",
    "gateway_dns",
    "pcap_veth",
    "tetragon_connect_hook",
    "target_image_boot",
)


def _network_scenario(ctx: _Ctx, out: dict[str, Outcome]) -> None:
    """Writes results into `out`; if it blows up midway, the results so far are kept."""
    tok = ctx.token()
    probe_name = f"probe-{tok}.invalid"
    payload = f"GET /pyre-doctor-{tok} HTTP/1.0"
    pcap = ctx.workdir / "client.pcap"
    with LabNetwork(
        ctx.shell,
        f"pyre-doctor-{tok}",
        subnet=DOCTOR_SUBNET,
        workdir=ctx.workdir / "net",
        labels={DOCTOR_LABEL: "1"},
        sleep=ctx.sleep,
    ) as net:
        client = net.run(PROBE_IMAGE, ["sleep", "300"], name="client")
        net.start_pcap(client, pcap)
        # tcpdump writes the 24-byte pcap header once it opens the interface; under load this
        # can be delayed — traffic is sent only once the capture is ready.
        if not ctx.poll(lambda: (ctx.shell.file_size(pcap) or 0) >= 24, attempts=80):
            raise LabError("tcpdump did not start capturing within 20 s")
        cur = tetragon.log_cursor(ctx.shell, ctx.tetragon_log)
        net.exec(client, ["sh", "-c", f"echo '{payload}' | nc -w 2 {SINKHOLE_IP} {SINKHOLE_PORT}"])
        net.exec(client, ["nslookup", "-type=a", probe_name])

        records: list[str] = []
        dst = f"{SINKHOLE_IP}:{SINKHOLE_PORT}"

        def egress_seen() -> bool:
            recs = net.gateway_log()
            records[:] = [r.model_dump_json() for r in recs]
            return any(
                r.kind == "tcp" and r.orig_dst == dst and payload.encode() in r.payload
                for r in recs
            )

        if ctx.poll(egress_seen):
            out["gateway_egress"] = (
                CheckStatus.OK,
                f"original destination {dst} and payload reached the sinkhole",
            )
        else:
            out["gateway_egress"] = CheckStatus.FAIL, f"sinkhole did not see {dst}: {records[-3:]}"

        dns = [r for r in net.gateway_log() if r.kind == "dns" and r.qname == probe_name]
        if dns and dns[0].answer == net.gateway_ip:
            out["gateway_dns"] = CheckStatus.OK, f"{probe_name} → {net.gateway_ip} (logged)"
        else:
            out["gateway_dns"] = CheckStatus.FAIL, f"no wildcard DNS answer: {dns}"

        hooks: list[str] = []

        def connect_seen() -> bool:
            hooks[:] = tetragon.find_connect(
                ctx.tetragon_since(cur), client, SINKHOLE_IP, SINKHOLE_PORT
            )
            return len(hooks) == len(tetragon.CONNECT_HOOKS)

        ctx.poll(connect_seen)
        if hooks:
            status = (
                CheckStatus.OK if len(hooks) == len(tetragon.CONNECT_HOOKS) else CheckStatus.WARN
            )
            out["tetragon_connect_hook"] = status, f"{dst} seen: {', '.join(hooks)}"
        else:
            out["tetragon_connect_hook"] = CheckStatus.FAIL, "no connect kprobe event"

        net.stop_captures()
        res = ctx.shell.run(["tcpdump", "-r", str(pcap), "-nn", f"dst host {SINKHOLE_IP}"])
        n = len([ln for ln in res.stdout.splitlines() if ln.strip()])
        if n:
            out["pcap_veth"] = CheckStatus.OK, f"{n} packets to {SINKHOLE_IP} in the host veth pcap"
        else:
            out["pcap_veth"] = CheckStatus.FAIL, f"no {SINKHOLE_IP} in the pcap: {res.stderr[:200]}"

        started = time.monotonic()
        target = net.run(TARGET_IMAGE, name="target", harden=False)
        url = f"http://{net.ip_of(target)}/"

        def http_up() -> bool:
            return net.exec(client, ["wget", "-q", "-O", "-", "-T", "3", url], timeout=10).ok

        if ctx.poll(http_up, attempts=60, interval=1.0):
            took = time.monotonic() - started
            ctx.notes["target_boot_seconds"] = f"{took:.1f}"
            out["target_image_boot"] = (
                CheckStatus.OK,
                f"{TARGET_IMAGE} answered HTTP on the lab network",
            )
        else:
            out["target_image_boot"] = CheckStatus.FAIL, f"{TARGET_IMAGE} did not answer HTTP"


PYRE_POLICIES = ("pyre-connect", "pyre-files", "pyre-escape", "pyre-boundary")
RESEARCHER_SUBNET = "10.88.251.0/24"


def _tetragon_policies(ctx: _Ctx) -> Outcome:
    res = ctx.shell.run(["docker", "exec", "tetragon", "tetra", "tracingpolicy", "list"])
    missing = [p for p in PYRE_POLICIES if p not in res.stdout]
    if missing:
        return (
            CheckStatus.FAIL,
            f"policies not loaded: {', '.join(missing)} (sudo lab/bootstrap.sh)",
        )
    return CheckStatus.OK, ", ".join(PYRE_POLICIES)


def _boundary_attempts(ctx: _Ctx) -> Outcome:
    # Two attempts the kernel turns away early: mount is refused by the seccomp profile before the
    # system call runs, and /proc/sysrq-trigger is read-only, so the open fails. Both must be seen.
    cur = tetragon.log_cursor(ctx.shell, ctx.tetragon_log)
    script = "mount -t tmpfs none /mnt; echo h > /proc/sysrq-trigger; true"
    ok, cid = ctx.docker(
        "run", "-d", "--label", f"{DOCTOR_LABEL}=1", PROBE_IMAGE, "sh", "-c", script
    )
    if not ok:
        return CheckStatus.FAIL, f"probe container did not start: {cid[:200]}"
    names = tetragon.ESCAPE_SYSCALLS.get(ctx.shell.machine(), {})
    state = {"seccomp": False, "open": False}

    def seen() -> bool:
        evs = ctx.tetragon_since(cur)
        denied = (
            tetragon.seccomp_denial(e)
            for e in tetragon.find_kprobe(evs, cid, tetragon.SECCOMP_HOOK)
        )
        state["seccomp"] = any(names.get(nr) == "mount" for nr in denied if nr is not None)
        opened = (
            tetragon.open_attempt(e) for e in tetragon.find_kprobe(evs, cid, tetragon.OPEN_HOOK)
        )
        state["open"] = "/proc/sysrq-trigger" in opened
        return all(state.values())

    hit = ctx.poll(seen)
    ctx.docker("rm", "-f", cid)
    if hit:
        return CheckStatus.OK, "refused mount (seccomp) and failed open of /proc/sysrq-trigger seen"
    missing = ", ".join(k for k, v in state.items() if not v)
    return CheckStatus.FAIL, f"boundary attempt not seen: {missing} (pyre-boundary policy)"


def _researcher_honeytoken_read(ctx: _Ctx) -> Outcome:
    """Is alice's honeytoken read in the researcher box mapped to that container in Tetragon?"""
    from . import researcher
    from .honeytokens import generate

    ok, _ = ctx.docker("image", "inspect", researcher.RESEARCHER_IMAGE)
    if not ok:
        return CheckStatus.FAIL, f"no {researcher.RESEARCHER_IMAGE} image (sudo lab/bootstrap.sh)"
    path = "/home/alice/.ssh/id_rsa"
    with LabNetwork(
        ctx.shell,
        f"pyre-doctor-r-{ctx.token()}",
        subnet=RESEARCHER_SUBNET,
        workdir=ctx.workdir / "rnet",
        labels={DOCTOR_LABEL: "1"},
        sleep=ctx.sleep,
    ) as net:
        hs = generate()
        cid = researcher.start(net, hs, staging=ctx.workdir / "ht-staging")
        cur = tetragon.log_cursor(ctx.shell, ctx.tetragon_log)
        owner = net.exec(cid, ["stat", "-c", "%U", path])
        if owner.stdout.strip() != "alice":
            return (
                CheckStatus.FAIL,
                f"honeytoken owner is not alice: {owner.stdout or owner.stderr}",
            )
        net.exec(cid, ["sh", "-c", f"cat {path} >/dev/null"])
        masks: list[int] = []

        def seen() -> bool:
            masks[:] = tetragon.find_file_access(ctx.tetragon_since(cur), cid, path)
            return any(m & tetragon.MAY_READ for m in masks)

        if ctx.poll(seen):
            return CheckStatus.OK, f"read of {path} mapped to the box's container"
        return CheckStatus.FAIL, f"honeytoken read not seen in Tetragon (masks: {masks})"


# -- orchestration ------------------------------------------------------------

_SINGLE: list[tuple[str, Callable[[_Ctx], Outcome]]] = [
    ("kernel_btf", _kernel_btf),
    ("copy_fail_guard", _copy_fail_guard),
    ("docker_rootful", _docker_rootful),
    ("tetragon_running", _tetragon_running),
    ("tetragon_exec_mapping", _tetragon_exec_mapping),
    ("br_netfilter", _br_netfilter),
    ("iptables_backend", _iptables_backend),
    ("docker_diff", _docker_diff),
    ("sensor_busybox_static", _sensor_busybox_static),
    ("rosetta_argv", _rosetta_argv),
    ("tetragon_policies", _tetragon_policies),
    ("boundary_attempts", _boundary_attempts),
    ("researcher_honeytoken_read", _researcher_honeytoken_read),
]

ALL_CHECKS: tuple[str, ...] = (
    "lab_marker",
    "root",
    *(name for name, _ in _SINGLE),
    *NETWORK_CHECKS,
)


def run_doctor(
    shell: Shell,
    *,
    lab_marker: Path = LAB_MARKER,
    sleep: Callable[[float], None] = time.sleep,
    token: Callable[[], str] = lambda: secrets.token_hex(4),
    isolation: Callable[[Shell], IsolationReport] | None = run_isolation,
) -> DoctorReport:
    if shell.read_text(lab_marker) is None:
        why = f"not a lab ({lab_marker} missing)"
        return DoctorReport(
            lab=False,
            checks=[CheckResult(name=n, status=CheckStatus.SKIP, detail=why) for n in ALL_CHECKS],
        )
    checks = [CheckResult(name="lab_marker", status=CheckStatus.OK, detail=str(lab_marker))]
    if not shell.is_root():
        checks.append(
            CheckResult(
                name="root",
                status=CheckStatus.FAIL,
                detail="root required: sudo .venv/bin/pyre doctor",
            )
        )
        checks += [
            CheckResult(name=n, status=CheckStatus.SKIP, detail="root required")
            for n in ALL_CHECKS[2:]
        ]
        return DoctorReport(lab=True, checks=checks)
    checks.append(CheckResult(name="root", status=CheckStatus.OK, detail="euid 0"))
    iso = isolation(shell) if isolation is not None else None

    workdir = Path(tempfile.mkdtemp(prefix="pyre-doctor-"))
    ctx = _Ctx(shell=shell, sleep=sleep, token=token, workdir=workdir)
    cleanup_labeled(shell, f"{DOCTOR_LABEL}=1")
    try:
        for name, fn in _SINGLE:
            checks.append(_timed(name, partial(fn, ctx)))
        started = time.monotonic()
        outcomes: dict[str, Outcome] = {}
        try:
            _network_scenario(ctx, outcomes)
        except Exception as exc:  # noqa: BLE001 — every error goes into the report
            for n in NETWORK_CHECKS:
                outcomes.setdefault(n, (CheckStatus.FAIL, f"scenario error: {exc}"))
        took = time.monotonic() - started
        for n in NETWORK_CHECKS:
            status, detail = outcomes.get(
                n, (CheckStatus.FAIL, "scenario did not reach this check")
            )
            if n == "target_image_boot" and "target_boot_seconds" in ctx.notes:
                detail += f" ({ctx.notes['target_boot_seconds']} s)"
            checks.append(CheckResult(name=n, status=status, detail=detail, seconds=round(took, 2)))
    finally:
        cleanup_labeled(shell, f"{DOCTOR_LABEL}=1")
        shutil.rmtree(workdir, ignore_errors=True)
    return DoctorReport(lab=True, checks=checks, isolation=iso)


def _timed(name: str, fn: Callable[[], Outcome]) -> CheckResult:
    started = time.monotonic()
    try:
        status, detail = fn()
    except Exception as exc:  # noqa: BLE001 — every error goes into the report
        status, detail = CheckStatus.FAIL, f"exception: {type(exc).__name__}: {exc}"
    return CheckResult(
        name=name, status=status, detail=detail, seconds=round(time.monotonic() - started, 2)
    )
