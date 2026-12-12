"""Where the lab is and how the web reaches it.

The lab is the user's choice: a Lima VM that PYRE's template sets up on this machine (the
default), or any Linux host the user runs themselves (a VM in VirtualBox, Proxmox, VMware or
KVM, a cloud instance, a spare box) reached over ssh. Either way the web only runs
`ssh <host> 'cd ~/pyre && sudo -n pyre …'`, so everything past the connection is the same.

The choice is stored in `~/.config/pyre/lab.yaml` (`PYRE_LAB_CONFIG` points elsewhere) and can be
changed on the Lab page. Every connection turns off agent and X11 forwarding: a PoC that escapes
on the lab must not find the user's keys there.
"""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ValidationError

from ..errors import InputError

LIMA_VM = "pyre-lab"
LIMA_HOST = f"lima-{LIMA_VM}"
LIMA_SSH_CONFIG = Path.home() / ".lima" / LIMA_VM / "ssh.config"
DEFAULT_CONFIG = Path.home() / ".config" / "pyre" / "lab.yaml"

# Options on every ssh call, before any config file is read (the first value wins in ssh).
COMMON_SSH_OPTS: tuple[str, ...] = (
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=8",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
)  # fmt: skip

# user@host, host, an IP (v4 or v6) or a Host alias from ~/.ssh/config. Never starts with "-".
_DEST = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")


class LabConfig(BaseModel):
    kind: Literal["lima", "ssh"] = "lima"
    host: str = ""  # ssh only: user@host, host or a Host alias
    port: int | None = None
    identity: str | None = None  # ssh only: private key file


def check_destination(raw: str) -> str:
    dest = raw.strip()
    if not _DEST.fullmatch(dest):
        raise InputError(
            f"not an ssh destination: {dest[:80]!r}. Give user@host, a host name, an IP address "
            "or a Host alias from your ssh config."
        )
    return dest


def check_config(cfg: LabConfig) -> LabConfig:
    """Validates a config before it is used or saved; raises InputError with what to fix."""
    if cfg.kind == "lima":
        return LabConfig()
    host = check_destination(cfg.host)
    port = cfg.port
    if port is not None and not 1 <= port <= 65535:
        raise InputError(f"ssh port out of range: {port}")
    identity = (cfg.identity or "").strip() or None
    if identity is not None:
        if identity.startswith("-"):
            raise InputError("the key file must be a path")
        if not Path(identity).expanduser().is_file():
            raise InputError(f"key file not found: {identity}")
    return LabConfig(kind="ssh", host=host, port=port, identity=identity)


def config_path() -> Path:
    return Path(os.environ.get("PYRE_LAB_CONFIG", str(DEFAULT_CONFIG))).expanduser()


def load_config(path: Path) -> LabConfig:
    """The stored choice; Lima when there is none. A broken file is an error, not a silent
    fallback to another lab."""
    if not path.is_file():
        return LabConfig()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return check_config(LabConfig.model_validate(data))
    except (yaml.YAMLError, ValidationError) as exc:
        raise InputError(f"{path}: not a valid lab config ({exc})") from exc


def save_config(cfg: LabConfig, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = cfg.model_dump(exclude_none=True)
    if cfg.kind == "lima":
        data = {"kind": "lima"}
    path.write_text(
        "# Where PYRE's lab runs (written by the Lab page). kind: lima | ssh\n"
        + yaml.safe_dump(data, sort_keys=False),
        encoding="utf-8",
    )


@dataclass(frozen=True)
class LabConnection:
    """How to reach the lab: the ssh destination and the options that go before it."""

    kind: Literal["lima", "ssh"]
    host: str
    opts: tuple[str, ...]

    @property
    def remote(self) -> bool:
        return self.kind == "ssh"

    @property
    def label(self) -> str:
        return "Lima VM pyre-lab on this machine" if self.kind == "lima" else f"ssh {self.host}"

    def ssh(self, *extra: str) -> list[str]:
        """`ssh` with the common and connection options, then `extra`; the caller adds the host."""
        return ["ssh", *COMMON_SSH_OPTS, *self.opts, *extra]

    def sync_args(self) -> list[str]:
        """Arguments for `lab/sync.sh`: the destination, then the ssh options."""
        return [self.host, *COMMON_SSH_OPTS, *self.opts]


def lima_connection(name: str = LIMA_VM, ssh_config: Path | None = None) -> LabConnection:
    """Lima writes an ssh config per VM; its host is `lima-<name>`."""
    cfg = ssh_config or Path.home() / ".lima" / name / "ssh.config"
    return LabConnection("lima", f"lima-{name}", ("-F", str(cfg)))


def connection(cfg: LabConfig, lima_ssh_config: Path = LIMA_SSH_CONFIG) -> LabConnection:
    if cfg.kind == "lima":
        return lima_connection(LIMA_VM, lima_ssh_config)
    opts: list[str] = ["-o", "StrictHostKeyChecking=accept-new"]
    if cfg.port:
        opts += ["-p", str(cfg.port)]
    if cfg.identity:
        opts += ["-i", str(Path(cfg.identity).expanduser()), "-o", "IdentitiesOnly=yes"]
    return LabConnection("ssh", cfg.host, tuple(opts))


class LabSettings:
    """The current lab choice, shared by the lab client, the VM status and the tunnels.

    `changed_at` lets the web drop lab check results that belong to a lab used before.
    """

    def __init__(
        self,
        cfg: LabConfig | None = None,
        *,
        path: Path | None = None,
        lima_ssh_config: Path = LIMA_SSH_CONFIG,
    ) -> None:
        self.path = path
        self.lima_ssh_config = lima_ssh_config
        self._cfg = cfg or LabConfig()
        self.changed_at = 0.0
        self._lock = threading.Lock()

    @classmethod
    def load(cls, path: Path | None = None) -> LabSettings:
        path = path or config_path()
        return cls(load_config(path), path=path)

    def config(self) -> LabConfig:
        with self._lock:
            return self._cfg

    def connection(self) -> LabConnection:
        return connection(self.config(), self.lima_ssh_config)

    def update(self, cfg: LabConfig) -> LabConfig:
        cfg = check_config(cfg)
        if self.path is not None:
            save_config(cfg, self.path)
        with self._lock:
            self._cfg = cfg
            self.changed_at = time.time()
        return cfg
