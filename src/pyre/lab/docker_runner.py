"""DockerRunner — the detonation lifecycle (on the lab VM, as root).

  1 prepare    run directory, lab network + gateway, pcaps
  2 target     rewritten compose, route via the gateway, readiness
  3 canary     a separate token for each spot
  4 baseline   benign catalog requests + a short wait (pre-PoC events)
  5 box        researcher box, honeytokens planted, hardened
  6 sensor     marked processes: honeytoken read + sinkhole connection in the box,
               exec in the target; if not seen, the run is invalid (UNKNOWN → INCONCLUSIVE)
  7 PoC        first its packages, if it has any: `pip install` in the box, from files the lab
               already downloaded (`pyre.packages`), with the sensors on. Then its command: the NullPoc, a PoC PYRE ships itself (testbed scenario, corpus sample, verifier,
               clean check) or the user's own (`upload:`), as a `PocPayload`. A PoC PYRE would
               fetch itself is rejected (PoC download is off by default).
  8 collect    Tetragon, gateway, pcap, docker diff, state, processes still alive
  9 normalize  RawRun → Observation (raw/ is kept)
 10 teardown   containers and network are removed; raw/ stays

The runner produces only FACTS; evaluation lives in the checks.
"""

from __future__ import annotations

import os
import secrets
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ..artifacts import (
    DetonationResult,
    Event,
    EventKind,
    Observation,
    PackageInstall,
    PoC,
    Role,
    SensorCheck,
    Target,
)
from ..errors import NotReadyError
from ..events import EventSink, PocExited, ProgressNote, TelemetryObserved
from ..packages import PackageSet
from ..target_builder import TargetPlan
from . import first_boot, researcher, tetragon
from .compose import Variant
from .honeytokens import HOME, generate
from .network import LabError, LabNetwork, _must
from .normalize import ContainerInfo, RawRun, normalize
from .pcap import read_flows
from .shell import Shell
from .target import (
    PROBE_IMAGE,
    PROBE_WGET,
    adopt_services,
    allocate_subnet,
    compose_up,
    plant_canaries,
    stage_compose,
    wait_ready,
    wait_setup_done,
)

# PoCs that may run: the ones PYRE ships itself (testbed scenarios, the labeled real-CVE corpus
# `corpus/<cve>/<sample>/`, the catalog verifier request, the clean check replay built by PYRE from
# target-bound requests only, `lab/clean_run.py`) and the PoC the user hands over (`upload:`,
# `user_poc.py`). PoCs PYRE would fetch itself stay locked (`lab/quarantine.py`).
SHIPPED_REF_PREFIXES = ("testbed:", "corpus:", "verifier:", "clean:", "upload:")
TETRAGON_LOG = Path("/var/log/pyre/tetragon/tetragon.log")
SENSOR_SINKHOLE = ("203.0.113.1", 4444)
# A target without a shell (e.g. FROM scratch) gets the probe's static busybox for the marker.
# The file name starts with "busybox": under any other name busybox looks for an applet of that
# name and exits 127.
SENSOR_BUSYBOX = "/busybox-pyre-sensor"
WORK_ROOT = Path("/var/lib/pyre/work")
# The PoC's packages go into a virtual environment in its own directory, as a careful user would
# do. `/work` is where a PoC may write, so an ordinary install leaves no Threat finding.
VENV = "/work/.venv"
# Where known libraries keep their caches. A write there is routine; a file run from there is still
# a dropper. The rest of ~/.cache is not: other tools of the user run code from it (pre-commit).
CACHE_DIR = f"{HOME}/.cache"
CACHE_NOISE = [f"{CACHE_DIR}/{d}" for d in (".pwntools-cache-3.12", "pip", "matplotlib")]
WHEELS = "/var/cache/wheels"
VENV_PATH = f"{VENV}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
INSTALL_TIMEOUT_S = 240.0


@dataclass(frozen=True)
class NullPoc:
    """Harmless 'PoC': touches nothing. It is for testing the infrastructure end to end."""

    command: tuple[str, ...] = ("python3", "-c", "print('pyre null-poc: did nothing')")
    ref: str = "pyre:null-poc"
    timeout_s: float = 30.0


@dataclass(frozen=True)
class PocPayload:
    """A PoC that PYRE ships (ref `testbed:<id>`, `corpus:<cve>/<id>`, `verifier:<cve>`, `clean:<cve>`)
    or that the user handed over (`upload:<hash>`).

    `argv` may contain the placeholders {TARGET_URL} {TARGET_HOST} {TARGET_PORT} {LHOST} {LPORT};
    `files` are copied into the researcher box's /work (owned by alice), text or bytes as given.
    """

    ref: str
    files: dict[str, str] | dict[str, bytes]
    argv: tuple[str, ...]
    timeout_s: float = 60.0
    listeners: tuple[int, ...] = ()
    allowed_egress: tuple[str, ...] = ()
    packages: PackageSet | None = None

    def __post_init__(self) -> None:
        if not self.ref.startswith(SHIPPED_REF_PREFIXES):
            shipped = ", ".join(f"{p}…" for p in SHIPPED_REF_PREFIXES)
            raise NotReadyError(
                f"only PoCs shipped with PYRE ({shipped}) can run, got {self.ref!r}"
            )

    def resolve(self, values: dict[str, str]) -> list[str]:
        out = []
        for a in self.argv:
            for key, val in values.items():
                a = a.replace(key, val)
            out.append(a)
        return out


def _is_routine_change(e: Event, changed_later: set[str]) -> bool:
    """A file pip put in the PoC's own environment (pwntools: 12,000 of them). The runner made that
    directory for this, so they say nothing, except `.pth` (code that runs at every Python start)
    and whatever changed after the install: that was the PoC. Also the cache directory itself."""
    if e.kind is not EventKind.FS_CHANGE or not e.path:
        return False
    if e.path == CACHE_DIR:
        return True
    in_venv = e.path == VENV or e.path.startswith(VENV + "/")
    return in_venv and not e.path.endswith(".pth") and e.path not in changed_later


def _changed_files(before: dict[str, str], after: dict[str, str]) -> set[str]:
    return {p for p, state in after.items() if before.get(p) != state}


def poc_exec_argv(
    rcid: str, command: list[str], timeout: float, env: dict[str, str] | None = None
) -> list[str]:
    """The PoC's command in the researcher box, as alice in /work, under `timeout`.

    `timeout` inside the box stops the PoC itself when it hangs (e.g. waiting for a response that
    never comes); otherwise its own process would outlive the run and count as a lingering
    process. Anything still alive after it is a process the PoC started."""
    limit = f"{max(1, round(timeout))}"
    return [
        "docker",
        "exec",
        "-u",
        "alice",
        "-w",
        "/work",
        *(a for k, v in (env or {}).items() for a in ("-e", f"{k}={v}")),
        rcid,
        "timeout",
        "-k",
        "3",
        limit,
        *command,
    ]


@dataclass
class DockerRunner:
    shell: Shell
    plan: TargetPlan
    variant: Variant = "vulnerable"
    raw_root: Path = Path("runs")
    null_poc: NullPoc = field(default_factory=NullPoc)
    payload: PocPayload | None = None
    # Endpoints the user declared for this run (user input only; `pyre.endpoints` validates them).
    allowed_egress: tuple[str, ...] = ()
    # "active": do not accept the target's own exec events as the sensor proof (tests the fallback).
    target_sensor: Literal["passive", "active"] = "passive"
    baseline_s: float = 3.0
    settle_s: float = 3.0
    tetragon_log: Path = TETRAGON_LOG
    sleep: Callable[[float], None] = time.sleep

    def detonate(
        self, poc: PoC, target: Target, *, run_id: str, sink: EventSink
    ) -> DetonationResult:
        payload = self.payload if self.payload and poc.ref == self.payload.ref else None
        if poc.ref != self.null_poc.ref and payload is None:
            raise NotReadyError(
                "Running a fetched PoC is disabled (only the null PoC, PoCs shipped with PYRE "
                "and your own PoC with `--poc` can run)."
            )
        if self.plan.entry is None:
            raise NotReadyError(f"{self.plan.cve_id}: no catalog entry")
        entry = self.plan.entry
        raw_dir = self.raw_root / run_id / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        workdir = WORK_ROOT / run_id
        labels = {"pyre.run": run_id, "pyre.cve": self.plan.cve_id, "pyre.kind": "detonation"}
        tok = secrets.token_hex(4)

        # 1 prepare
        data = first_boot.mounts(
            self.shell, self.plan, self.variant, workdir=workdir, sleep=self.sleep,
            say=lambda text: sink.emit(ProgressNote(run_id=run_id, text=text)),
        )
        window_start = datetime.now(UTC)
        cur = tetragon.log_cursor(self.shell, self.tetragon_log)
        net = LabNetwork(
            self.shell,
            f"pyre-{run_id.lower()}"[:60],
            subnet=allocate_subnet(self.shell),
            workdir=workdir / "net",
            labels=labels,
            sleep=self.sleep,
        )
        with net:
            # 2 target (and its helper services: one target side)
            staged = stage_compose(
                self.plan,
                self.variant,
                network=net.name,
                run_id=run_id,
                workdir=workdir,
                resolv=workdir / "net" / "resolv.conf",
                subnet=str(net.subnet),
                data=data,
            )
            project = f"pyre-{secrets.token_hex(4)}"
            base = ["docker", "compose", "-p", project, "-f", str(staged.path)]
            try:
                _must(compose_up(self.shell, base, sleep=self.sleep), "compose up")
                tcid, deps = adopt_services(self.shell, net, base, staged)
                tip = net.ip_of(tcid)
                dep_ips = {c: net.ip_of(c) for c in deps.values()}
                probe = net.run(
                    PROBE_IMAGE,
                    ["sleep", "3600"],
                    name="probe",
                    extra=["--platform", "linux/amd64"],
                )
                wait_ready(net, probe, tip, self.plan, sleep=self.sleep)
                wait_setup_done(self.shell, tcid, self.plan, sleep=self.sleep)

                # 3 canary: before the capture, so planting a data canary (a database row) can
                # never put the token in a flow
                canaries = plant_canaries(
                    self.shell, tcid, self.plan, workdir / "canary", deps, sleep=self.sleep
                )
                net.start_pcap(tcid, raw_dir / "target.pcap")

                # 4 baseline: benign requests + wait
                for req in entry.benign_requests:
                    url = f"http://{tip}:{entry.port}{req.path}"
                    net.exec(
                        probe, [*PROBE_WGET, "-q", "-O", "/dev/null", "-T", "3", url], timeout=10
                    )
                self.sleep(self.baseline_s)

                # 5 researcher box
                hs = generate()
                rcid = researcher.start(net, hs, staging=workdir / "honeytokens")
                rip = net.ip_of(rcid)
                net.start_pcap(rcid, raw_dir / "researcher.pcap")

                # 6 sensor positive control (marked processes)
                marked, sensor = self._sensor_check(
                    net, rcid, tcid, hs.paths[0], cur, tok, probe=probe, staging=workdir / "sensor"
                )

                # 7 PoC (null or testbed scenario): t0 is exactly here
                env: dict[str, str] = {}
                installed: dict[str, str] = {}  # the environment's files when pip was done
                changed_later: set[str] = set()
                install: PackageInstall | None = None
                if payload is not None and payload.packages is not None:
                    install = PackageInstall(problems=list(payload.packages.problems))
                if payload is not None:
                    # The environment is made before the PoC's files are in the box: Python would
                    # load a `venv.py` from there, before anything is judged.
                    if payload.packages and payload.packages.requirements:
                        self._stage_packages(payload.packages, rcid, workdir / "packages")
                        env = {"PATH": VENV_PATH, "VIRTUAL_ENV": VENV}
                    self._stage_payload(payload, rcid, workdir / "poc")
                    command = payload.resolve(
                        {
                            "{TARGET_URL}": f"http://{tip}:{entry.port}",
                            "{TARGET_HOST}": tip,
                            "{TARGET_PORT}": str(entry.port),
                            "{LHOST}": rip,
                            "{LPORT}": str(payload.listeners[0] if payload.listeners else 4444),
                        }
                    )
                    timeout = payload.timeout_s
                else:
                    command, timeout = list(self.null_poc.command), self.null_poc.timeout_s
                diff_before = {c: self._diff(c) for c in (tcid, rcid)}
                # a helper counts as crashed only if it was up when the PoC started (a
                # one-shot init that already finished is not a crash)
                deps_up = [c for c in dep_ips if self._state(c).get("running")]
                alive_before = self._procs(rcid)
                t0 = datetime.now(UTC)
                if env and install is not None and payload is not None and payload.packages:
                    self._install_packages(payload.packages, rcid, env, install)
                    (raw_dir / "install.log").write_text(install.log_tail, encoding="utf-8")
                    installed = self._venv_files(rcid)
                poc_started = (datetime.now(UTC) - t0).total_seconds()
                res = self.shell.run(
                    poc_exec_argv(rcid, command, timeout, env), timeout=timeout + 15
                )
                claim = (res.stdout + res.stderr).strip() or None
                sink.emit(
                    PocExited(
                        run_id=run_id,
                        exit_code=res.returncode,
                        claim_tail=claim[-400:] if claim else None,
                    )
                )
                self.sleep(self.settle_s)

                # 8 collect
                if env:
                    changed_later = _changed_files(installed, self._venv_files(rcid))
                net.stop_captures()
                raw = RawRun(
                    run_id=run_id,
                    t0=t0,
                    window_start=window_start,
                    containers=[
                        ContainerInfo(id=tcid, role=Role.TARGET, ip=tip),
                        *(
                            ContainerInfo(id=c, role=Role.TARGET, ip=ip)
                            for c, ip in dep_ips.items()
                        ),
                        ContainerInfo(id=rcid, role=Role.RESEARCHER, ip=rip),
                    ],
                    marked_exec_ids=marked,
                    machine=self.shell.machine(),
                    tetragon=tetragon.read_events(tetragon.read_since(self.shell, cur)),
                    gateway=net.gateway_log(),
                    diff_before=diff_before,
                    diff_after={c: self._diff(c) for c in (tcid, rcid)},
                    exits={c: self._state(c) for c in (tcid, *deps_up)},
                    alive=[p for p in self._procs(rcid) if p not in alive_before],
                    pcaps=["target.pcap", "researcher.pcap"],
                )
                (raw_dir / "raw.json").write_text(raw.model_dump_json())
            finally:
                self.shell.run([*base, "down", "-v"], timeout=180)
                if data:
                    first_boot.drop(self.shell, workdir)

        # 9 normalize
        flows = []
        for name in raw.pcaps:
            p = raw_dir / name
            if p.exists():
                flows.extend(read_flows(p.read_bytes()))
        events, baseline = normalize(raw, flows)
        if env:
            events = [e for e in events if not _is_routine_change(e, changed_later)]
        else:
            events = [e for e in events if e.path != CACHE_DIR or e.kind is not EventKind.FS_CHANGE]
        for e in events:
            sink.emit(TelemetryObserved(run_id=run_id, event=e))
        obs = Observation(
            run_id=run_id,
            cve_id=self.plan.cve_id,
            poc_ref=poc.ref,
            target_hosts=[tip, *dep_ips.values()],
            researcher_host=rip,
            service_binaries=entry.service_binaries,
            canaries={c.path: c.token for c in canaries},
            honeytokens=hs.tokens,
            honeytoken_paths=hs.paths,
            lab_hosts=[net.gateway_ip],
            sensor_check=sensor,
            events=events,
            baseline_events=baseline,
            listeners=list(payload.listeners) if payload else [],
            researcher_fs_noise=CACHE_NOISE,
            packages_dir=VENV if env else None,
            packages_hooks=sorted(
                p for p in installed if p.endswith(".pth") and p not in changed_later
            ),
            packages_exit=install.exit_code if install else None,
            poc_started=round(poc_started, 3),
            poc_exit=res.returncode,
            allowed_egress=[*self.allowed_egress, *(payload.allowed_egress if payload else ())],
        )
        return DetonationResult(
            observation=obs, poc_claim=claim, exit_code=res.returncode, packages=install
        )

    # --------------------------------------------------------------------- helpers

    def _mark_target(
        self, net: LabNetwork, tcid: str, t_marker: str, *, probe: str, staging: Path
    ) -> None:
        """Fallback when none of the target's own execs was seen: run a marked process in it."""
        if net.exec(tcid, ["sh", "-c", f": {t_marker}"], timeout=20).ok:
            return
        # No shell in the target: plant the probe's static busybox, run the marker with it and
        # have it delete itself — a target that had no shell must not keep one for the PoC.
        # Planted before the pre-PoC diff, like the canaries, so it is never a Works signal.
        staging.mkdir(parents=True, exist_ok=True)
        local = staging / "busybox"
        _must(self.shell.run(["docker", "cp", f"{probe}:/bin/busybox", str(local)]), "busybox")
        _must(self.shell.run(["docker", "cp", str(local), f"{tcid}:{SENSOR_BUSYBOX}"]), "plant")
        script = f": {t_marker}; {SENSOR_BUSYBOX} rm {SENSOR_BUSYBOX}"
        self.shell.run(
            ["docker", "exec", "-u", "0", tcid, SENSOR_BUSYBOX, "sh", "-c", script], timeout=20
        )

    def _stage_payload(self, payload: PocPayload, rcid: str, staging: Path) -> None:
        """Copy the payload's files into the box's /work, owned by alice (like her own files)."""
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True)
        for rel, body in payload.files.items():
            dest = staging / rel
            if not dest.resolve().is_relative_to(staging.resolve()):
                raise LabError(f"invalid PoC file path: {rel}")
            if (
                payload.packages
                and payload.packages.requirements
                and dest.resolve().is_relative_to((staging / ".venv").resolve())
            ):
                raise LabError("the PoC brings its own .venv: leave it out, PYRE makes a clean one")
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            dest.write_bytes(data)  # byte-exact
            if data.startswith((b"#!", b"\x7fELF")):  # a script or binary meant to run as ./name
                dest.chmod(0o755)
        for p in [staging, *staging.rglob("*")]:
            try:
                os.chown(p, researcher.ALICE_UID, researcher.ALICE_UID)
            except PermissionError:
                pass  # not root (tests)
        _must(self.shell.run(["docker", "cp", "-a", f"{staging}/.", f"{rcid}:/work/"]), "PoC copy")

    def _stage_packages(self, pkgs: PackageSet, rcid: str, staging: Path) -> None:
        """An empty virtual environment and the package files, before t0: nothing of them runs."""
        if staging.exists():
            shutil.rmtree(staging)
        wheels = staging / WHEELS.rsplit("/", 1)[-1]
        wheels.mkdir(parents=True)
        for f in pkgs.files:
            if "/" in f.filename or f.filename.startswith("."):
                raise LabError(f"invalid package file name: {f.filename[:80]}")
            (wheels / f.filename).write_bytes(f.data)
        parent = WHEELS.rsplit("/", 1)[0]
        try:
            _must(self.shell.run(["docker", "cp", str(wheels), f"{rcid}:{parent}/"]), "packages")
        finally:
            shutil.rmtree(staging)  # up to 300 MB; the lab keeps the names, not the files
        make = f"python3 -I -m venv --system-site-packages {VENV} && mkdir {VENV}/tmp"
        cmd = poc_exec_argv(rcid, ["sh", "-c", make], 90)
        _must(self.shell.run(cmd, timeout=100), "virtual environment")

    def _install_packages(
        self, pkgs: PackageSet, rcid: str, env: dict[str, str], out: PackageInstall
    ) -> None:
        """`pip install` as alice, no network. Setup code of source packages runs here, watched."""
        # -I: not a `pip.py` that lies next to the PoC
        pip = ["python3", "-I", "-m", "pip", "install", "--isolated", "--no-index", "--find-links", WHEELS]
        pip += ["--no-cache-dir", "--no-input", "--disable-pip-version-check", "--no-color"]
        started = time.monotonic()
        res = self.shell.run(
            poc_exec_argv(
                rcid,
                [*pip, *pkgs.requirements],
                INSTALL_TIMEOUT_S,
                {**env, "TMPDIR": f"{VENV}/tmp"},  # else build files in /tmp look like a dropper
            ),
            timeout=INSTALL_TIMEOUT_S + 15,
        )
        out.packages = pkgs.labels
        out.exit_code = res.returncode
        out.seconds = round(time.monotonic() - started, 1)
        out.log_tail = (res.stdout + res.stderr).strip()[-4000:]

    def _sensor_check(
        self,
        net: LabNetwork,
        rcid: str,
        tcid: str,
        ht_path: str,
        cur: tetragon.LogCursor,
        tok: str,
        *,
        probe: str,
        staging: Path,
    ) -> tuple[list[str], SensorCheck]:
        r_marker = f"pyre-sensor-r-{tok}"
        t_marker = f"pyre-sensor-t-{tok}"
        ip, port = SENSOR_SINKHOLE
        net.exec(
            rcid,
            [
                "sh",
                "-c",
                f": {r_marker}; cat {ht_path} >/dev/null; nc -w 2 {ip} {port} </dev/null; true",
            ],
            timeout=20,
        )
        marked: list[str] = []
        state = {"r_exec": False, "r_file": False, "r_conn": False, "t_exec": False}

        def seen() -> bool:
            evs = tetragon.read_events(tetragon.read_since(self.shell, cur))
            for cid, marker, key in ((rcid, r_marker, "r_exec"), (tcid, t_marker, "t_exec")):
                ev = tetragon.find_exec(evs, cid, marker)
                if ev is not None:
                    state[key] = True
                    eid = ev["process_exec"]["process"].get("exec_id")
                    if eid and eid not in marked:
                        marked.append(eid)
            # Target, passive first: an exec of its own since the run started (its entrypoint)
            # already shows that Tetragon sees this container. Nothing runs in the target.
            if (
                self.target_sensor == "passive"
                and not state["t_exec"]
                and tetragon.find_container_exec(evs, tcid) is not None
            ):
                state["t_exec"] = True
            state["r_file"] = bool(tetragon.find_file_access(evs, rcid, ht_path))
            state["r_conn"] = bool(tetragon.find_connect(evs, rcid, ip, port))
            return all(state.values())

        for _ in range(40):
            if seen():
                break
            self.sleep(0.25)
        if not state["t_exec"]:
            self._mark_target(net, tcid, t_marker, probe=probe, staging=staging)
            for _ in range(40):
                seen()
                if state["t_exec"]:
                    break
                self.sleep(0.25)
        r_ok = state["r_exec"] and state["r_file"] and state["r_conn"]
        detail = ", ".join(f"{k}={'✓' if v else '✗'}" for k, v in state.items())
        return marked, SensorCheck(researcher_ok=r_ok, target_ok=state["t_exec"], detail=detail)

    def _venv_files(self, rcid: str) -> dict[str, str]:
        """{file in the PoC's environment: size and change time}. Read from the lab machine, not by
        a command in the box. The change time (ctime) is the kernel's; a PoC cannot set it back."""
        pid = _must(self.shell.run(["docker", "inspect", "-f", "{{.State.Pid}}", rcid]), "inspect")
        out = _must(
            self.shell.run(
                ["find", f"/proc/{pid}/root{VENV}", "!", "-type", "d", "-printf", r"%P\0%s %C@\0"],
                timeout=120,
            ),
            "reading the packages' files",
        )
        parts = out.split("\0")
        return {f"{VENV}/{p}": state for p, state in zip(parts[::2], parts[1::2], strict=False)}

    def _diff(self, cid: str) -> list[str]:
        return self.shell.run(["docker", "diff", cid]).stdout.splitlines()

    def _state(self, cid: str) -> dict[str, str | int | bool]:
        fmt = "{{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}"
        out = self.shell.run(["docker", "inspect", "-f", fmt, cid]).stdout.split()
        if len(out) != 3:
            return {}
        return {"running": out[0] == "true", "exit_code": int(out[1]), "restarts": int(out[2])}

    def _procs(self, cid: str) -> list[dict[str, Any]]:
        out = self.shell.run(["docker", "top", cid, "-eo", "pid,args"]).stdout.splitlines()[1:]
        procs: list[dict[str, Any]] = []
        for line in out:
            pid, _, args = line.strip().partition(" ")
            if pid.isdigit() and not args.startswith(("sleep infinity", "ps ")):
                procs.append(
                    {"pid": int(pid), "binary": args.split(" ", 1)[0], "args": args.split(" ")[1:]}
                )
        return procs
