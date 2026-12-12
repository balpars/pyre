"""Isolation check: what a PoC that escaped its container would land on."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path

from pyre.lab import isolation as iso
from pyre.lab.isolation import IsoCheck, IsolationReport, IsoStatus
from pyre.lab.shell import Background, CommandResult


class _NoProc:
    def stop(self) -> None: ...


class FakeShell:
    """Files and command answers given up front; everything else is missing."""

    def __init__(
        self,
        files: dict[str, str] | None = None,
        commands: dict[str, CommandResult] | None = None,
        dirs: dict[str, list[str]] | None = None,
        handler: Callable[[list[str]], CommandResult] | None = None,
    ) -> None:
        self.files = files or {}
        self.commands = commands or {}
        self.dirs = dirs or {}
        self.handler = handler

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        argv = list(argv)
        if self.handler is not None:
            return self.handler(argv)
        return self.commands.get(argv[0], CommandResult(127, "", "not found"))

    def spawn(self, argv: Sequence[str]) -> Background:
        return _NoProc()

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        return self.files.get(str(path))

    def file_size(self, path: Path) -> int | None:
        text = self.files.get(str(path))
        return None if text is None else len(text)

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        return None

    def list_dir(self, path: Path) -> list[Path]:
        return [path / name for name in self.dirs.get(str(path), [])]

    def is_root(self) -> bool:
        return True

    def machine(self) -> str:
        return "x86_64"


def _virt(answer: str, code: int = 0, proc_version: str = "Linux version 6.8") -> IsoCheck:
    shell = FakeShell(
        files={"/proc/version": proc_version},
        commands={"systemd-detect-virt": CommandResult(code, answer + "\n", "")},
    )
    return iso.virtualization(shell)


def test_virtualization() -> None:
    assert _virt("kvm").status is IsoStatus.OK
    assert _virt("oracle").status is IsoStatus.OK  # VirtualBox
    bare = _virt("none", code=1)  # systemd-detect-virt exits 1 when there is none
    assert bare.status is IsoStatus.WARN and "bare metal" in bare.detail
    assert _virt("docker").status is IsoStatus.BAD
    assert _virt("lxc").status is IsoStatus.BAD
    wsl = _virt("none", code=1, proc_version="Linux version 5.15-microsoft-standard-WSL2")
    assert wsl.status is IsoStatus.BAD and "wsl" in wsl.detail
    assert _virt("", code=127).status is IsoStatus.INFO


def _mounts(*lines: str) -> IsoCheck:
    return iso.host_shares(FakeShell(files={"/proc/self/mounts": "\n".join(lines)}))


def test_host_shares() -> None:
    base = ("/dev/vda1 / ext4 rw,relatime 0 0", "cidata /mnt/lima-cidata iso9660 ro 0 0")
    assert _mounts(*base).status is IsoStatus.OK
    rw = _mounts(*base, "mount0 /Users/alice virtiofs rw,relatime 0 0")
    assert rw.status is IsoStatus.BAD and "/Users/alice (virtiofs)" in rw.detail
    ro = _mounts(*base, "share /media/sf_home vboxsf ro,relatime 0 0")
    assert ro.status is IsoStatus.WARN and "read-only" in ro.detail
    volume = _mounts(*base, "nas:/v /var/lib/docker/volumes/x/_data nfs4 rw 0 0")
    assert volume.status is IsoStatus.OK
    rosetta = _mounts(*base, "vz-rosetta /mnt/lima-rosetta virtiofs rw,relatime 0 0")
    assert rosetta.status is IsoStatus.OK  # Lima on a Mac: the translator, not your files


def _ss(out: str) -> IsoCheck:
    return iso.docker_api(FakeShell(commands={"ss": CommandResult(0, out, "")}))


def test_docker_api() -> None:
    sshd = 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
    assert _ss(sshd).status is IsoStatus.OK
    public = 'LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:* users:(("dockerd",pid=9,fd=5))'
    bad = _ss(sshd + "\n" + public)
    assert bad.status is IsoStatus.BAD and "0.0.0.0:2375" in bad.detail
    local = 'LISTEN 0 4096 127.0.0.1:2375 0.0.0.0:* users:(("dockerd",pid=9,fd=5))'
    assert _ss(local).status is IsoStatus.WARN
    assert iso.docker_api(FakeShell()).status is IsoStatus.INFO  # no ss


def _containers(*rows: dict[str, str]) -> IsoCheck:
    out = "\n".join(json.dumps(r) for r in rows)
    return iso.other_containers(FakeShell(commands={"docker": CommandResult(0, out, "")}))


def test_other_containers() -> None:
    ours = (
        {"Names": "tetragon", "Labels": ""},
        {"Names": "pyre-t1-target", "Labels": "pyre.run=t1,pyre.role=target"},
        {"Names": "ctf-web", "Labels": "pyre.ctf=web-1"},
        {"Names": "pyre-nasl-redis", "Labels": ""},  # made before it had a label
    )
    assert _containers(*ours).status is IsoStatus.OK
    shared = _containers(*ours, {"Names": "postgres", "Labels": "com.docker.compose.project=app"})
    assert shared.status is IsoStatus.WARN and "postgres" in shared.detail


def _metadata(answers: dict[str, tuple[str, str]]) -> IsoCheck:
    """answers: URL path -> (HTTP status, body); anything else gets no answer."""

    def handler(argv: list[str]) -> CommandResult:
        path = argv[-1].removeprefix(iso.METADATA_URL)
        code, body = answers.get(path, ("000", ""))
        return CommandResult(0 if code != "000" else 28, f"{body}\n{code}", "")

    return iso.cloud_metadata(FakeShell(handler=handler))


def test_cloud_metadata() -> None:
    assert _metadata({}).status is IsoStatus.OK
    plain = _metadata({"/": ("200", "latest")})
    assert plain.status is IsoStatus.WARN and "IMDSv2" in plain.fix
    aws = _metadata(
        {"/": ("200", "latest"), "/latest/meta-data/iam/security-credentials/": ("200", "lab-role")}
    )
    assert aws.status is IsoStatus.BAD and "AWS role lab-role" in aws.detail
    gcp = _metadata(
        {"/": ("200", ""), "/computeMetadata/v1/instance/service-accounts/": ("200", "default/")}
    )
    assert gcp.status is IsoStatus.BAD and "GCP" in gcp.detail


def test_secrets_and_agent() -> None:
    clean = FakeShell(
        files={
            "/home/alice/.ssh/authorized_keys": "ssh-ed25519 AAA",
            "/home/alice/.ssh/id_ed25519.pub": "x",
        },
        dirs={"/home": ["alice"]},
    )
    assert iso.secrets(clean).status is IsoStatus.OK
    dirty = FakeShell(
        files={
            "/home/alice/.ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "/root/.aws/credentials": "[default]",
            "/root/.docker/config.json": '{"auths": {"ghcr.io": {"auth": "eA=="}}}',
        },
        dirs={"/home": ["alice"]},
    )
    found = iso.secrets(dirty)
    assert found.status is IsoStatus.WARN
    for path in (
        "/home/alice/.ssh/id_ed25519",
        "/root/.aws/credentials",
        "/root/.docker/config.json",
    ):
        assert path in found.detail
    assert iso.ssh_agent(FakeShell(dirs={"/tmp": ["tmux-0"]})).status is IsoStatus.OK
    agent = FakeShell(dirs={"/tmp": ["ssh-XyZ"], "/tmp/ssh-XyZ": ["agent.1234"]})
    assert iso.ssh_agent(agent).status is IsoStatus.WARN


def test_report_level_and_broken_check() -> None:
    def broken(_shell: object) -> IsoCheck:
        raise RuntimeError("boom")

    def weak(_shell: object) -> IsoCheck:
        return IsoCheck(name="weak", status=IsoStatus.WARN, detail="w")

    shell = FakeShell(files={"/etc/machine-id": "abc\n"})
    rep = iso.run_isolation(shell, (broken, weak))  # type: ignore[arg-type]
    assert [c.status for c in rep.checks] == [IsoStatus.INFO, IsoStatus.WARN]
    assert "boom" in rep.checks[0].detail
    assert rep.level == "warn" and rep.machine_id == "abc"
    # a fresh lab with nothing to answer: no exception, nothing bad
    assert iso.run_isolation(FakeShell()).level in ("ok", "warn")


def test_host_checks() -> None:
    rep = IsolationReport(checks=[], machine_id="m1")
    same = iso.host_checks(rep, remote=True, local_id="m1")
    assert same.level == "bad" and same.checks[0].name == "same_machine"
    other = iso.host_checks(rep, remote=True, local_id="m2")
    assert other.level == "ok" and other.checks[0].name == "lab_kind"
    assert other.checks[0].status is IsoStatus.INFO
    lima = iso.host_checks(rep, remote=False, local_id="")
    assert lima.checks[0].status is IsoStatus.OK and "Lima" in lima.checks[0].detail
