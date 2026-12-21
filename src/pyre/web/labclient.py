"""The only place where the web touches the lab.

Lab jobs (doctor, bring up/tear down target, null PoC detonation, run export)
run as root in the lab; the web calls them as `pyre ... --json` over ssh (the CLI here is only
internal plumbing, not a user interface). Where the lab is (a Lima VM on this machine or a
Linux host the user runs) is in `labconn`. For a Lima VM, status and start go through
`limactl` on the host; for an ssh lab, status is whether ssh gets through. The code sync uses
`lab/sync.sh` either way; which Lima template to use on which host is in `host_support`.

User input is validated here before it enters a command; every argument in the
remote command string is quoted with `shlex.quote`. `subprocess` is always called
with an argument list (no `shell=True`).
"""

from __future__ import annotations

import json
import platform
import re
import shlex
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Protocol

from ..context import normalize_cve
from ..endpoints import normalize_endpoints
from ..errors import InputError
from ..user_poc import UserPoc
from .labconn import LIMA_VM, LabConnection, LabSettings, lima_connection
from .labimage import LabImage, lab_image, lima_template, template_arch

LAB_VM = LIMA_VM
REPO_ROOT = Path(__file__).resolve().parents[3]  # when installed from the source tree: repo root
# sudo -n: fail at once instead of waiting for a password nobody can type (no tty over ssh).
REMOTE_PREFIX = "cd ~/pyre && sudo -n PYTHONDONTWRITEBYTECODE=1 .venv/bin/pyre"
# Installs Docker, Tetragon with PYRE's policies, and the lab images (idempotent).
BOOTSTRAP = "cd ~/pyre && sudo -n bash lab/bootstrap.sh"
VARIANTS = ("vulnerable", "patched", "mitigated")
_UNREACHABLE = (255, 124, 127)  # ssh could not connect / timed out / could not start

# Lab target id: t<time>-<cve>-<variant>-<hex>, always lowercase.
_TARGET_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")  # a leading "-" must not count as an option
# Local run id: <YYYYmmddTHHMMSSZ>-<cve>-<hex>; 'T' and 'Z' are uppercase.
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_MAX_ID = 120

OnLine = Callable[[str], None]


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def error_text(self) -> str:
        """Short error text to show the user."""
        text = (self.stderr or self.stdout).strip()
        return text[-2000:] if text else f"exit code {self.returncode}"

    @property
    def unreachable(self) -> bool:
        return self.returncode in _UNREACHABLE


# --------------------------------------------------------------------------- validation


def check_cve(value: str) -> str:
    """Valid CVE id (uppercase) or InputError."""
    return normalize_cve(value)


def check_target_id(value: str) -> str:
    if len(value) > _MAX_ID or not _TARGET_ID.match(value):
        raise InputError(f"invalid target id: {value!r}")
    return value


def check_run_id(value: str) -> str:
    if len(value) > _MAX_ID or not _RUN_ID.match(value):
        raise InputError(f"invalid run id: {value!r}")
    return value


def check_sample_id(value: str) -> str:
    """A corpus sample id (`corpus/<cve>/<id>/`)."""
    if len(value) > _MAX_ID or not _TARGET_ID.match(value):
        raise InputError(f"invalid sample id: {value!r}")
    return value


def check_challenge_id(value: str) -> str:
    from ..ctf import CtfError, check_id

    try:
        return check_id(value)
    except CtfError as exc:
        raise InputError(str(exc)) from exc


def check_port(value: int) -> int:
    from ..lab.ctf_run import PORT_RANGE

    if value not in PORT_RANGE:
        raise InputError(f"port must be in {PORT_RANGE.start}-{PORT_RANGE.stop - 1}")
    return value


def check_testbed_id(value: str) -> str:
    """A testbed app or scenario id, or 'all'."""
    if len(value) > _MAX_ID or not _TARGET_ID.match(value):
        raise InputError(f"invalid testbed id: {value!r}")
    return value


def check_testbed_variant(value: str) -> str:
    if value not in ("vulnerable", "patched", "all"):
        raise InputError(f"invalid variant: {value!r} (vulnerable | patched | all)")
    return value


def check_variant(value: str) -> str:
    if value not in VARIANTS:
        raise InputError(f"invalid variant: {value!r} (vulnerable | patched | mitigated)")
    return value


# --------------------------------------------------------------------------- running


def run_streaming(
    argv: Sequence[str],
    *,
    timeout: float,
    on_line: OnLine | None = None,
    stdin_text: str | None = None,
    stream_stdout: bool = False,
) -> CommandResult:
    """Run the command with an argument list; pass stderr lines to `on_line` as they come
    (stdout lines too with `stream_stdout`, for setup scripts that log there).
    `stdin_text` is written to the command's stdin (then closed), e.g. files that must not go on
    a command line or to disk."""
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL if stdin_text is None else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        return CommandResult(127, "", f"could not start command: {exc}")
    out: list[str] = []
    err: list[str] = []

    def pump(stream: IO[str] | None, sink: list[str], cb: OnLine | None) -> None:
        if stream is None:
            return
        for line in stream:
            sink.append(line)
            if cb is not None:
                cb(line.rstrip("\n"))

    threads = [
        threading.Thread(
            target=pump, args=(proc.stdout, out, on_line if stream_stdout else None), daemon=True
        ),
        threading.Thread(target=pump, args=(proc.stderr, err, on_line), daemon=True),
    ]
    for t in threads:
        t.start()
    if stdin_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        except OSError:
            pass  # the command exited early; its error is in stderr
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        err.append(f"\ntimed out after {timeout:.0f}s, command stopped")
        code = 124
    for t in threads:
        t.join(timeout=5)
    return CommandResult(code, "".join(out), "".join(err))


@dataclass(frozen=True)
class BytesResult:
    returncode: int
    data: bytes
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class LabClient(Protocol):
    """Runs `pyre <args>` in the lab. Tests use a fake version."""

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult: ...

    def run_bytes(self, args: Sequence[str], *, timeout: float) -> BytesResult: ...


def build_ssh_command(args: Sequence[str], conn: LabConnection) -> list[str]:
    """ssh argument list. The remote side gets a single shell string; every argument is quoted."""
    remote = " ".join([REMOTE_PREFIX, *(shlex.quote(a) for a in args)])
    return [*conn.ssh(), conn.host, remote]


class SshLabClient:
    """Connects to whichever lab `settings` points at (Lima's ssh config, or the user's host)."""

    def __init__(self, settings: LabSettings | None = None) -> None:
        self.settings = settings or LabSettings.load()

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult:
        argv = build_ssh_command(args, self.settings.connection())
        return run_streaming(argv, timeout=timeout, on_line=on_line, stdin_text=stdin_text)

    def run_bytes(self, args: Sequence[str], *, timeout: float) -> BytesResult:
        argv = build_ssh_command(args, self.settings.connection())
        try:
            proc = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired:
            return BytesResult(124, b"", f"timed out after {timeout:.0f}s")
        except OSError as exc:
            return BytesResult(127, b"", f"could not start command: {exc}")
        return BytesResult(proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace"))


class Lab:
    """Lab commands: validates the arguments, then hands them to `LabClient`."""

    def __init__(self, client: LabClient) -> None:
        self.client = client
        self._turn = threading.Lock()

    def _job(
        self,
        args: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult:
        """A command that starts containers. Two at once would show up in each other's network
        and process checks, so they take turns."""
        if not self._turn.acquire(blocking=False):
            if on_line:
                on_line("Another lab job is running. This one starts when it is done.")
            self._turn.acquire()
        try:
            return self.client.run(args, timeout=timeout, on_line=on_line, stdin_text=stdin_text)
        finally:
            self._turn.release()

    def doctor(self, on_line: OnLine | None = None) -> CommandResult:
        return self._job(["doctor", "--json"], timeout=600, on_line=on_line)

    def target_up(self, cve: str, variant: str, on_line: OnLine | None = None) -> CommandResult:
        args = ["target", "up", check_cve(cve), "--variant", check_variant(variant), "--keep"]
        return self._job([*args, "--json"], timeout=1800, on_line=on_line)

    def target_ls(self) -> CommandResult:
        return self.client.run(["target", "ls", "--json"], timeout=60)

    def target_down(self, target_id: str, on_line: OnLine | None = None) -> CommandResult:
        args = ["target", "down", check_target_id(target_id)]
        return self.client.run(args, timeout=600, on_line=on_line)

    def detonate_null(
        self, cve: str, on_line: OnLine | None = None, *, allowed_egress: Sequence[str] = ()
    ) -> CommandResult:
        """Full detonation with the null PoC (see `detonate`)."""
        return self.detonate(cve, on_line, allowed_egress=allowed_egress)

    def detonate(
        self,
        cve: str,
        on_line: OnLine | None = None,
        *,
        allowed_egress: Sequence[str] = (),
        sample: str | None = None,
        user_poc: UserPoc | None = None,
    ) -> CommandResult:
        """Full detonation: the null PoC, a corpus sample shipped with PYRE, or the user's own
        PoC (its files go on stdin, never on the command line).

        stdout: RunRecord JSON; stderr: event lines. `allowed_egress`: endpoints the user
        declared for the run (validated again here).
        """
        if sample and user_poc is not None:
            raise InputError("Choose one: a corpus sample or your own PoC.")
        args = ["run", check_cve(cve)]
        if user_poc is not None:
            args += ["--poc-stdin"]
        else:
            args += ["--sample", check_sample_id(sample)] if sample else ["--null-poc"]
        args += ["--json", "--events"]
        for endpoint in normalize_endpoints(allowed_egress):
            args += ["--allow-egress", endpoint]
        stdin = user_poc.model_dump_json() if user_poc is not None else None
        return self._job(args, timeout=1800, on_line=on_line, stdin_text=stdin)

    def clean_check(self, run_id: str, on_line: OnLine | None = None) -> CommandResult:
        """Build the clean check for a lab run (replays on fresh targets). stdout: CleanCheck JSON."""
        args = ["clean-check", check_run_id(run_id), "--tools", "--json"]
        return self._job(args, timeout=3600, on_line=on_line)

    def ctf_build(self, run_id: str, on_line: OnLine | None = None) -> CommandResult:
        """Build a CTF challenge from a working run and prove its solve. stdout: Challenge JSON."""
        return self._job(
            ["ctf", "build", check_run_id(run_id), "--json"], timeout=3600, on_line=on_line
        )

    def ctf_up(self, challenge_id: str, port: int, on_line: OnLine | None = None) -> CommandResult:
        """Start a challenge machine on the lab's 127.0.0.1:<port>. stdout: Machine JSON."""
        args = ["ctf", "up", check_challenge_id(challenge_id), "--port", str(check_port(port))]
        return self._job([*args, "--json"], timeout=1800, on_line=on_line)

    def ctf_down(self, challenge_id: str, on_line: OnLine | None = None) -> CommandResult:
        args = ["ctf", "down", check_challenge_id(challenge_id)]
        return self.client.run(args, timeout=600, on_line=on_line)

    def ctf_ls(self) -> CommandResult:
        return self.client.run(["ctf", "ls", "--json"], timeout=60)

    def testbed_check(self, app: str, variant: str, on_line: OnLine | None = None) -> CommandResult:
        """Testbed level A. stdout: a JSON list of BringUpReport; stderr: one line per check."""
        args = ["testbed", "check", check_testbed_id(app)]
        args += ["--variant", check_testbed_variant(variant), "--json"]
        return self._job(args, timeout=3600, on_line=on_line)

    def testbed_run(
        self, app: str, scenario: str, variant: str, on_line: OnLine | None = None
    ) -> CommandResult:
        """Testbed level B. stdout: a JSON list of ScenarioReport; stderr: one line per run."""
        args = ["testbed", "run", check_testbed_id(app), check_testbed_id(scenario)]
        args += ["--variant", check_testbed_variant(variant), "--json"]
        return self._job(args, timeout=4 * 3600, on_line=on_line)

    def setup_lab(self, cve: str, spec_json: str, on_line: OnLine | None = None) -> CommandResult:
        """Setup check level 2. The user's files go on stdin (never on the command line or to
        disk on this side). stdout: SetupLabResult JSON; stderr: one line per step."""
        args = ["setup-lab", check_cve(cve), "--stdin", "--json"]
        # the stress test runs a few dozen detonations
        return self._job(args, timeout=4 * 3600, on_line=on_line, stdin_text=spec_json)

    def sweep(self, cve: str, on_line: OnLine | None = None) -> CommandResult:
        """Version sweep. stdout: SweepResult JSON; stderr: one line per version and request."""
        return self._job(
            ["sweep", check_cve(cve), "--json"], timeout=6 * 3600, on_line=on_line
        )

    def export_run(self, run_id: str) -> BytesResult:
        """The run directory in the lab, as a tar."""
        return self.client.run_bytes(["export-run", check_run_id(run_id)], timeout=300)


# --------------------------------------------------------------------------- host support


@dataclass(frozen=True)
class HostSupport:
    """Which Lima template sets up the lab VM on this host; `template` is None if unsupported."""

    name: str
    template: str | None  # relative to the repo root
    needs: str  # what is needed besides Lima, or why it is not supported


def host_support(system: str | None = None, machine: str | None = None) -> HostSupport:
    """Lab VM: Apple virtualization + Rosetta on Mac, QEMU/KVM on Linux; both with Lima.

    Target and researcher images are amd64 (same digest on every machine). On Apple Silicon
    Tetragon sees the real binary/argv under Rosetta (doctor: rosetta_argv); on x86_64
    Linux they run natively. ARM Linux needs QEMU emulation, not tried yet.
    Windows is planned later only as a *guest* (the target of certain CVEs).
    """
    system = system or platform.system()
    machine = (machine or platform.machine()).lower()
    arm = machine in ("arm64", "aarch64")
    x86 = machine in ("x86_64", "amd64")
    if system == "Darwin":
        if arm:
            return HostSupport(
                "macOS (Apple Silicon)",
                "lab/lima/pyre-lab-mac.yaml",
                "Lima runs the lab with Apple's virtualization and Rosetta for amd64 images.",
            )
        return HostSupport(
            f"macOS ({machine})",
            None,
            "Intel Macs are not supported: the lab template relies on Apple Silicon and Rosetta.",
        )
    if system == "Linux":
        if x86:
            return HostSupport(
                "Linux (x86_64)",
                "lab/lima/pyre-lab-linux.yaml",
                "Lima runs the lab with QEMU. Install QEMU (Debian/Ubuntu: "
                "qemu-system-x86 qemu-utils ovmf) and make sure you can use /dev/kvm "
                "(add yourself to the kvm group, then log in again).",
            )
        return HostSupport(
            f"Linux ({machine})",
            None,
            "ARM Linux hosts are not supported yet: the amd64 target images would run under "
            "QEMU emulation, which the lab's sensors have not been checked with.",
        )
    return HostSupport(
        f"{system or 'unknown'} ({machine})",
        None,
        "Run PYRE on macOS (Apple Silicon) or Linux (x86_64).",
    )


# --------------------------------------------------------------------------- VM and sync


@dataclass(frozen=True)
class VmStatus:
    """Lima VM status: "Running", "Stopped", "missing" (no VM), "no-lima" (no limactl)
    or "unknown". For a lab over ssh (`remote`): "Running" (ssh gets through) or "unreachable"."""

    status: str
    detail: str = ""
    remote: bool = False

    @property
    def running(self) -> bool:
        return self.status == "Running"

    @property
    def needs_setup(self) -> bool:
        return self.status in ("missing", "no-lima")

    @property
    def text(self) -> str:
        """Short name shown in the badge."""
        if self.remote:
            return "reachable" if self.running else "unreachable"
        return {"missing": "not set up", "no-lima": "Lima not installed"}.get(
            self.status, self.status
        )


Runner = Callable[..., CommandResult]


@dataclass(frozen=True)
class Step:
    title: str
    argv: list[str]
    timeout: float


PROBE_TIMEOUT_S = 3  # "is the lab there?", asked while a page loads


class LabVm:
    """Whether the lab is up. A Lima VM: status and start via `limactl` on this machine. A lab
    over ssh: whether ssh gets through (the user starts that machine). Code sync via
    `lab/sync.sh` for both."""

    def __init__(
        self,
        name: str = LAB_VM,
        *,
        runner: Runner = run_streaming,
        repo_root: Path = REPO_ROOT,
        cache_s: float = 5.0,
        host: HostSupport | None = None,
        settings: LabSettings | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.name = name
        self.env = env
        self.runner = runner
        self.repo_root = repo_root
        self.cache_s = cache_s
        self.host = host or host_support()
        self.settings = settings or LabSettings.load()
        self._cached: tuple[float, VmStatus] | None = None
        self._lock = threading.Lock()

    @property
    def conn(self) -> LabConnection:
        conn = self.settings.connection()
        if not conn.remote and self.name != LAB_VM:
            return lima_connection(self.name)  # another Lima VM (tests, a second lab)
        return conn

    def status(self) -> VmStatus:
        with self._lock:
            if self._cached:
                at, known = self._cached
                away = known.status == "unreachable"
                # An unreachable ssh host costs a connect timeout per check: ask less often.
                if time.monotonic() - at < self.cache_s * (3 if away else 1):
                    return known
                if away and self.cache_s:
                    # Pages must not wait for a lab that is away (a demo with the network off):
                    # they show the last answer while one thread asks again.
                    self._cached = (time.monotonic(), known)
                    threading.Thread(target=self._ask, daemon=True).start()
                    return known
        return self._ask()

    def _ask(self) -> VmStatus:
        conn = self.conn
        if conn.remote:
            ssh, *opts = conn.ssh()
            probe = [ssh, "-o", f"ConnectTimeout={PROBE_TIMEOUT_S}", *opts, conn.host, "true"]
            res = self.runner(probe, timeout=15)
            st = (
                VmStatus("Running", remote=True)
                if res.ok
                else VmStatus("unreachable", _last_line(res.error_text()), remote=True)
            )
        else:
            res = self.runner(["limactl", "list", "--json", self.name], timeout=15)
            st = _parse_vm_status(res, self.name)
        with self._lock:
            if self.conn == conn:  # not an answer about a lab the user has since switched from
                self._cached = (time.monotonic(), st)
        return st

    def forget(self) -> None:
        with self._lock:
            self._cached = None

    # ------------------------------------------------------------------ setting the lab up

    def bootstrap_argv(self) -> list[str]:
        conn = self.conn
        if conn.remote:
            return [*conn.ssh(), conn.host, BOOTSTRAP]
        return ["limactl", "shell", self.name, "--", "bash", "-lc", BOOTSTRAP]

    def _install_steps(self, prebuilt: bool = False) -> list[Step]:
        install = (
            "Check the lab software (already in the prebuilt image)"
            if prebuilt
            else "Install Docker, Tetragon and the lab images (a few minutes)"
        )
        return [
            Step(
                "Copy PYRE into the lab",
                ["bash", str(self.sync_script), *self.conn.sync_args()],
                900,
            ),
            Step(
                install,
                self.bootstrap_argv(),
                3600,
            ),
        ]

    def _run_steps(self, steps: list[Step], on_line: OnLine | None) -> CommandResult:
        say = on_line or (lambda _line: None)
        res = CommandResult(0, "", "")
        try:
            for n, step in enumerate(steps, 1):
                say(f"== Step {n} of {len(steps)}: {step.title}")
                res = self.runner(
                    step.argv, timeout=step.timeout, on_line=on_line, stream_stdout=True
                )
                if not res.ok:
                    return CommandResult(
                        res.returncode,
                        res.stdout,
                        f"Step {n} ({step.title}) failed.\n{res.error_text()}",
                    )
            say("== Done. Next: the lab check.")
            return res
        finally:
            self.forget()

    def _setup_problem(self) -> str | None:
        if not self.can_sync:
            return "lab/sync.sh not found: setting up a lab needs PYRE's source checkout."
        if self.conn.remote:
            return None
        if not self.host.template:
            return self.host.needs
        if not self.template_found:
            return f"The Lima template {self.host.template} is not in this installation."
        return None

    def create(self, on_line: OnLine | None = None) -> CommandResult:
        """A Lima lab from nothing: create the VM from this host's template, start it, copy PYRE
        in, install the lab software. Steps already done (VM exists, VM running) are skipped."""
        if self.conn.remote:
            return CommandResult(2, "", "This lab is a host you run. Use Install lab software.")
        problem = self._setup_problem()
        if problem:
            return CommandResult(2, "", problem)
        self.forget()
        st = self.status()
        if st.status == "no-lima":
            return CommandResult(127, "", f"Lima is not installed. {self.host.needs}")
        if st.status == "unknown":
            return CommandResult(1, "", f"Could not read the VM's state: {st.detail}")
        steps: list[Step] = []
        written: Path | None = None
        image: LabImage | None = None
        if st.status == "missing":
            template = str(self.repo_root / str(self.host.template))
            title = "Create the VM (downloads Ubuntu 24.04 the first time)"
            image = self.image()
            if image:
                fd, name = tempfile.mkstemp(prefix="pyre-lab-", suffix=".yaml")
                with open(fd, "w", encoding="utf-8") as f:
                    f.write(lima_template(Path(template).read_text(encoding="utf-8"), image))
                written = Path(name)
                template = name
                title = (
                    f"Create the VM from the prebuilt lab image ({image.size_text}, "
                    "downloaded the first time only)"
                )
            steps.append(
                Step(
                    title, ["limactl", "create", "--tty=false", "--name", self.name, template], 1800
                )
            )
        if not st.running:
            steps.append(Step("Start the VM", ["limactl", "start", "--tty=false", self.name], 900))
        try:
            return self._run_steps([*steps, *self._install_steps(image is not None)], on_line)
        finally:
            if written:
                written.unlink(missing_ok=True)

    def image(self) -> LabImage | None:
        """The prebuilt lab image Create lab would use here, if any (`labimage`)."""
        if self.conn.remote or not self.template_found:
            return None
        text = (self.repo_root / str(self.host.template)).read_text(encoding="utf-8")
        arch = template_arch(text)
        return lab_image(self.repo_root, arch, self.env) if arch else None

    def install(self, on_line: OnLine | None = None) -> CommandResult:
        """Copy PYRE into a lab that is up and install the lab software (Lima VM or your host)."""
        problem = self._setup_problem()
        if problem:
            return CommandResult(2, "", problem)
        if not self.status().running:
            return CommandResult(2, "", "The lab is not up. Start it first.")
        return self._run_steps(self._install_steps(), on_line)

    def reset(self, on_line: OnLine | None = None) -> CommandResult:
        """Delete the Lima VM and create it again: a clean lab after a suspicious run."""
        if self.conn.remote:
            return CommandResult(
                2, "", "PYRE does not delete a host you run. Restore your snapshot."
            )
        problem = self._setup_problem()
        if problem:
            return CommandResult(2, "", problem)
        say = on_line or (lambda _line: None)
        say("== Delete the VM")
        res = self.runner(
            ["limactl", "delete", "--force", self.name], timeout=300, on_line=on_line,
            stream_stdout=True,
        )  # fmt: skip
        self.forget()
        if not res.ok:
            return CommandResult(
                res.returncode, res.stdout, f"Could not delete the VM.\n{res.error_text()}"
            )
        return self.create(on_line)

    def start(self, on_line: OnLine | None = None) -> CommandResult:
        self.forget()
        if self.conn.remote:
            return CommandResult(2, "", "This lab is a machine you run yourself: start it there.")
        try:
            return self.runner(
                ["limactl", "start", "--tty=false", self.name], timeout=600, on_line=on_line
            )
        finally:
            self.forget()

    @property
    def template_found(self) -> bool:
        """Whether this host's Lima template is in the source tree (not in a pip install)."""
        return bool(self.host.template) and (self.repo_root / str(self.host.template)).is_file()

    @property
    def sync_script(self) -> Path:
        return self.repo_root / "lab" / "sync.sh"

    @property
    def can_sync(self) -> bool:
        return self.sync_script.is_file()

    def sync(self, on_line: OnLine | None = None) -> CommandResult:
        """Copy the working tree to the VM and install it (only when running from a source tree)."""
        if not self.can_sync:
            return CommandResult(
                2, "", "lab/sync.sh not found (not running from a source checkout)"
            )
        argv = ["bash", str(self.sync_script), *self.conn.sync_args()]
        return self.runner(argv, timeout=900, on_line=on_line)


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines[-1][:200] if lines else ""


def _parse_vm_status(res: CommandResult, name: str) -> VmStatus:
    if res.returncode == 127:
        return VmStatus("no-lima", "limactl is not installed")
    for line in res.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("name") == name:
            return VmStatus(str(data.get("status") or "unknown"))
    if res.ok or "not found" in res.stderr or "No instance" in res.stderr:
        return VmStatus("missing", f"no Lima instance named {name}")
    return VmStatus("unknown", res.error_text())
