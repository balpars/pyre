"""Isolation check: is the lab a safe place to run hostile PoCs?

The lab doctor proves the sensors work. This asks something else: if a PoC broke out of its
container, what would it land on? Each check looks at one way the lab could be tied to things
that matter (a host folder, a shared Docker, cloud credentials, the user's keys) and says what
to change. Nothing here blocks a run. The web shows the result and warns, the user decides.

Runs in the lab as root (part of `pyre doctor`); every OS contact goes through `Shell`. The web
adds what only it can see (whether the lab is the machine the browser runs on, which kind of lab
it is): `host_checks`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, computed_field

from .shell import Shell


class IsoStatus(str, Enum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    BAD = "bad"


class IsoCheck(BaseModel):
    name: str
    status: IsoStatus
    detail: str
    fix: str = ""


class IsolationReport(BaseModel):
    checks: list[IsoCheck]
    machine_id: str = (
        ""  # the lab's /etc/machine-id: tells the web whether the lab is its own machine
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def level(self) -> Literal["ok", "warn", "bad"]:
        statuses = {c.status for c in self.checks}
        if IsoStatus.BAD in statuses:
            return "bad"
        if IsoStatus.WARN in statuses:
            return "warn"
        return "ok"

    def with_checks(self, extra: list[IsoCheck]) -> IsolationReport:
        return IsolationReport(checks=[*extra, *self.checks], machine_id=self.machine_id)


Check = Callable[[Shell], IsoCheck]

# systemd-detect-virt names for containers (a lab inside one shares the kernel underneath).
_CONTAINERS = frozenset(
    {"docker", "podman", "lxc", "lxc-libvirt", "systemd-nspawn", "openvz", "rkt", "wsl", "proot",
     "pouch"}
)  # fmt: skip
# Filesystems that bring another machine's files into the lab.
_SHARED_FS = frozenset(
    {"virtiofs", "9p", "vboxsf", "fuse.sshfs", "sshfs", "nfs", "nfs4", "cifs", "smb3",
     "fuse.vmhgfs-fuse", "vmhgfs", "fuse.lima-sshfs"}
)  # fmt: skip
# Real credentials an escaped PoC would look for, relative to a home directory.
_SECRET_FILES = (
    ".aws/credentials",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".azure/msal_token_cache.json",
    ".kube/config",
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".netrc",
)
_KEY_NAMES = ("id_rsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk", "id_dsa")
METADATA_URL = "http://169.254.169.254"


def virtualization(shell: Shell) -> IsoCheck:
    version = shell.read_text(Path("/proc/version")) or ""
    res = shell.run(["systemd-detect-virt"], timeout=10)
    kind = (res.stdout.strip().splitlines() or [""])[0]
    if "microsoft" in version.lower() and kind in ("", "none", "wsl"):
        kind = "wsl"
    if kind in _CONTAINERS:
        return IsoCheck(
            name="virtualization",
            status=IsoStatus.BAD,
            detail=f"The lab runs inside a container ({kind}), not a VM. A PoC that escapes its "
            "own container reaches the machine underneath.",
            fix="Run the lab in a VM or on a spare machine.",
        )
    if kind == "none":
        return IsoCheck(
            name="virtualization",
            status=IsoStatus.WARN,
            detail="The lab runs on bare metal. A PoC that escapes lands on real hardware, and "
            "there is no snapshot to roll back to.",
            fix="Fine for a spare machine you can wipe. For anything else, use a VM.",
        )
    if not kind:
        return IsoCheck(
            name="virtualization",
            status=IsoStatus.INFO,
            detail="Could not tell whether the lab is a VM (systemd-detect-virt gave nothing).",
        )
    return IsoCheck(name="virtualization", status=IsoStatus.OK, detail=f"Virtual machine ({kind})")


def host_shares(shell: Shell) -> IsoCheck:
    writable: list[str] = []
    readonly: list[str] = []
    for line in (shell.read_text(Path("/proc/self/mounts")) or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] not in _SHARED_FS:
            continue
        where = parts[1].replace("\\040", " ")
        if where.startswith("/var/lib/docker/"):
            continue  # a container's own volume
        if parts[0] == "vz-rosetta":
            continue  # Apple's Rosetta translator (Lima on a Mac), not the user's files
        (readonly if "ro" in parts[3].split(",") else writable).append(f"{where} ({parts[2]})")
    fix = "Remove the shared folders (Lima: `mounts: []`, VirtualBox: Shared Folders, VMware: Shared Folders)."
    if writable:
        return IsoCheck(
            name="host_shares",
            status=IsoStatus.BAD,
            detail="Folders from another machine are mounted writable: "
            f"{', '.join(writable)}. A PoC that escapes could change those files.",
            fix=fix,
        )
    if readonly:
        return IsoCheck(
            name="host_shares",
            status=IsoStatus.WARN,
            detail=f"Folders from another machine are mounted read-only: {', '.join(readonly)}. "
            "A PoC that escapes could read them.",
            fix=fix,
        )
    return IsoCheck(
        name="host_shares", status=IsoStatus.OK, detail="No shared folders from another machine"
    )


def docker_api(shell: Shell) -> IsoCheck:
    res = shell.run(["ss", "-Hltnp"], timeout=10)
    if not res.ok:
        return IsoCheck(
            name="docker_api", status=IsoStatus.INFO, detail="Could not list listening ports (ss)."
        )
    open_on: list[str] = []
    for line in res.stdout.splitlines():
        if '"dockerd"' not in line:
            continue
        parts = line.split()
        if len(parts) >= 4:
            open_on.append(parts[3])
    public = [a for a in open_on if not a.startswith(("127.", "[::1]"))]
    if public:
        return IsoCheck(
            name="docker_api",
            status=IsoStatus.BAD,
            detail=f"Docker's API is open on the network ({', '.join(public)}). Anyone who "
            "reaches it, a PoC included, is root on the lab.",
            fix="Remove the tcp:// entry from dockerd's hosts (daemon.json or its systemd unit).",
        )
    if open_on:
        return IsoCheck(
            name="docker_api",
            status=IsoStatus.WARN,
            detail=f"Docker's API listens on {', '.join(open_on)}. Any process on the lab can "
            "use it without the socket's permissions.",
            fix="Use the unix socket only.",
        )
    return IsoCheck(
        name="docker_api", status=IsoStatus.OK, detail="Docker's API is on its unix socket only"
    )


def other_containers(shell: Shell) -> IsoCheck:
    res = shell.run(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=30)
    if not res.ok:
        return IsoCheck(
            name="other_containers", status=IsoStatus.INFO, detail="Could not list containers."
        )
    others: list[str] = []
    for line in res.stdout.splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        name = str(c.get("Names", ""))
        labels = str(c.get("Labels", ""))
        # PYRE's: Tetragon, anything with a pyre.* label, and its tool containers (pyre-…)
        if name == "tetragon" or name.startswith("pyre-") or "pyre." in labels:
            continue
        others.append(name or str(c.get("ID", "?")))
    if others:
        shown = ", ".join(sorted(others)[:5]) + (" …" if len(others) > 5 else "")
        return IsoCheck(
            name="other_containers",
            status=IsoStatus.WARN,
            detail=(
                f"{len(others)} container{'s' if len(others) > 1 else ''} here "
                f"{'are' if len(others) > 1 else 'is'} not PYRE's ({shown}). The lab shares "
                "Docker with other work, so a PoC that escapes reaches that work too."
            ),
            fix="Give the lab a machine or VM of its own.",
        )
    return IsoCheck(name="other_containers", status=IsoStatus.OK, detail="Only PYRE's containers")


def _curl(shell: Shell, path: str, *headers: str) -> tuple[str, str]:
    """(HTTP status, body) from the metadata address; status "000" if nothing answered."""
    argv = ["curl", "-s", "-m", "2", "-w", "\n%{http_code}"]
    for h in headers:
        argv += ["-H", h]
    res = shell.run([*argv, METADATA_URL + path], timeout=10)
    body, _, code = res.stdout.rpartition("\n")
    return (code.strip() or "000"), body.strip()


def cloud_metadata(shell: Shell) -> IsoCheck:
    code, _ = _curl(shell, "/")
    if code == "000":
        return IsoCheck(
            name="cloud_metadata", status=IsoStatus.OK, detail="No cloud metadata service answers"
        )
    fix = (
        "Give the lab instance no role, service account or managed identity. On AWS also require "
        "IMDSv2 with a hop limit of 1."
    )
    aws_code, aws_role = _curl(shell, "/latest/meta-data/iam/security-credentials/")
    gcp_code, gcp_sa = _curl(
        shell, "/computeMetadata/v1/instance/service-accounts/", "Metadata-Flavor: Google"
    )
    found = []
    if aws_code == "200" and aws_role:
        found.append(f"AWS role {aws_role.splitlines()[0][:60]}")
    if gcp_code == "200" and gcp_sa:
        found.append("a GCP service account")
    if found:
        return IsoCheck(
            name="cloud_metadata",
            status=IsoStatus.BAD,
            detail=f"The cloud metadata service hands out credentials here ({', '.join(found)}). "
            "A PoC that escapes could take them and act in your cloud account.",
            fix=fix,
        )
    return IsoCheck(
        name="cloud_metadata",
        status=IsoStatus.WARN,
        detail="A cloud metadata service answers at 169.254.169.254. No credentials were offered "
        "to a plain request, but a PoC that escapes could still read the instance's details.",
        fix=fix,
    )


def _homes(shell: Shell) -> list[Path]:
    return [Path("/root"), *shell.list_dir(Path("/home"))]


def secrets(shell: Shell) -> IsoCheck:
    found: list[str] = []
    for home in _homes(shell):
        for rel in _SECRET_FILES:
            if shell.file_size(home / rel):
                found.append(str(home / rel))
        docker_cfg = shell.read_text(home / ".docker" / "config.json") or ""
        if '"auth"' in docker_cfg:
            found.append(str(home / ".docker/config.json"))
        for key in _KEY_NAMES:
            if shell.file_size(home / ".ssh" / key):
                found.append(str(home / ".ssh" / key))
    if found:
        shown = ", ".join(found[:6]) + (" …" if len(found) > 6 else "")
        return IsoCheck(
            name="secrets",
            status=IsoStatus.WARN,
            detail=f"Real credentials are stored on the lab: {shown}. A PoC that escapes would "
            "look for exactly these.",
            fix="Keep keys and tokens you use elsewhere off the lab.",
        )
    return IsoCheck(
        name="secrets", status=IsoStatus.OK, detail="No ssh keys or cloud tokens on the lab"
    )


def ssh_agent(shell: Shell) -> IsoCheck:
    sockets = [
        sock
        for d in shell.list_dir(Path("/tmp"))
        if d.name.startswith("ssh-")
        for sock in shell.list_dir(d)
        if sock.name.startswith("agent.")
    ]
    if sockets:
        return IsoCheck(
            name="ssh_agent",
            status=IsoStatus.WARN,
            detail=f"An ssh agent is forwarded into the lab ({sockets[0].parent}). "
            "While it is, a PoC that escapes can sign in wherever your keys work.",
            fix="Connect to the lab without agent forwarding (no `ssh -A`, `ForwardAgent no`). "
            "PYRE's own connections never forward it.",
        )
    return IsoCheck(name="ssh_agent", status=IsoStatus.OK, detail="No forwarded ssh agent")


CHECKS: tuple[Check, ...] = (
    virtualization,
    host_shares,
    docker_api,
    other_containers,
    cloud_metadata,
    secrets,
    ssh_agent,
)


def run_isolation(shell: Shell, checks: tuple[Check, ...] = CHECKS) -> IsolationReport:
    out: list[IsoCheck] = []
    for check in checks:
        try:
            out.append(check(shell))
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
            out.append(
                IsoCheck(name=check.__name__, status=IsoStatus.INFO, detail=f"check failed: {exc}")
            )
    machine_id = (shell.read_text(Path("/etc/machine-id")) or "").strip()
    return IsolationReport(checks=out, machine_id=machine_id)


# --------------------------------------------------------------------------- web side


def local_machine_id() -> str:
    try:
        return Path("/etc/machine-id").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def host_checks(report: IsolationReport, *, remote: bool, local_id: str) -> IsolationReport:
    """What only the web can see: whether the lab is this machine, and which kind of lab it is."""
    extra: list[IsoCheck] = []
    if report.machine_id and local_id and report.machine_id == local_id:
        extra.append(
            IsoCheck(
                name="same_machine",
                status=IsoStatus.BAD,
                detail="The lab is this machine. PoCs run next to your browser, your files and "
                "your keys.",
                fix="Run the lab in a VM or on another machine.",
            )
        )
    if remote:
        extra.append(
            IsoCheck(
                name="lab_kind",
                status=IsoStatus.INFO,
                detail="A Linux host you run yourself, reached over ssh. Keep a snapshot, or be "
                "ready to reinstall it after a suspicious run.",
            )
        )
    else:
        extra.append(
            IsoCheck(
                name="lab_kind",
                status=IsoStatus.OK,
                detail="A Lima VM from PYRE's template: no shared folders, no forwarded ports, "
                "and it can be deleted and created again.",
            )
        )
    return report.with_checks(extra)
