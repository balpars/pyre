"""Reach CTF machines in the lab VM from this machine's browser: one ssh port forward per machine.

A challenge machine publishes its port on the lab VM's 127.0.0.1 only (the VM forwards no ports to
the host on purpose). The web opens `ssh -N -L 127.0.0.1:<port>:127.0.0.1:<port>` with Lima's ssh
config, so the machine shows up on this host's 127.0.0.1:<port>, and on nothing else.
"""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from .labclient import DEFAULT_SSH_CONFIG, LAB_HOST


class Proc(Protocol):
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def wait(self, timeout: float | None = None) -> int: ...


def ssh_forward_command(port: int, *, ssh_config: Path, host: str = LAB_HOST) -> list[str]:
    return [
        "ssh",
        "-F",
        str(ssh_config),
        "-N",
        # Its own connection, not Lima's shared master: through the master the forward would
        # outlive this process, and stopping the process would not close it.
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=15",
        "-L",
        f"127.0.0.1:{port}:127.0.0.1:{port}",
        host,
    ]


def _spawn(argv: list[str]) -> Proc:
    return subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


class Tunnels:
    """Challenge id → (port, ssh process). Stopped on demand and when the web app exits."""

    def __init__(
        self,
        spawn: Callable[[list[str]], Proc] = _spawn,
        ssh_config: Path = DEFAULT_SSH_CONFIG,
    ) -> None:
        self._spawn = spawn
        self._ssh_config = ssh_config
        self._open: dict[str, tuple[int, Proc]] = {}
        self._lock = threading.Lock()

    def start(self, cid: str, port: int) -> None:
        self.stop(cid)
        proc = self._spawn(ssh_forward_command(port, ssh_config=self._ssh_config))
        with self._lock:
            self._open[cid] = (port, proc)

    def port(self, cid: str) -> int | None:
        """The forwarded port, if the tunnel is still alive."""
        with self._lock:
            entry = self._open.get(cid)
            if entry is None:
                return None
            port, proc = entry
            if proc.poll() is not None:
                del self._open[cid]
                return None
            return port

    def ports_in_use(self) -> set[int]:
        with self._lock:
            return {port for port, _ in self._open.values()}

    def stop(self, cid: str) -> None:
        with self._lock:
            entry = self._open.pop(cid, None)
        if entry is not None:
            _end(entry[1])

    def stop_all(self) -> None:
        with self._lock:
            entries = list(self._open.values())
            self._open.clear()
        for _, proc in entries:
            _end(proc)


def _end(proc: Proc) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
