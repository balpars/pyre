"""Tetragon JSON export parsers (pure).

Container mapping: the `process.docker` field is the first 31 characters of the container ID
(spec §3). The same marker can also appear in host processes (e.g. `docker run ... <marker>`);
matching always requires the container prefix as well.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .shell import Shell

DOCKER_ID_LEN = 31
CONNECT_HOOKS = frozenset({"security_socket_connect", "tcp_connect"})

TetragonEvent = dict[str, Any]


@dataclass(frozen=True)
class LogCursor:
    """Where a run started reading the export file: the file's inode and the byte offset."""

    path: Path
    inode: int | None
    offset: int


def log_cursor(shell: Shell, path: Path) -> LogCursor:
    ident = shell.file_ident(path)
    return LogCursor(path, ident[0] if ident else None, ident[1] if ident else 0)


def read_since(shell: Shell, cur: LogCursor) -> str:
    """Everything written since the cursor, across rotations.

    Tetragon renames the full export file next to it (tetragon-<time>.log) and starts a new
    one. Reading only the current file from the old offset would silently lose the run's
    events, so: find the file the cursor points into by its inode, read it from the offset,
    then every file rotated after it, then the current file from the start.
    """
    ident = shell.file_ident(cur.path)
    if ident is not None and (cur.inode is None or ident[0] == cur.inode):
        return shell.read_text(cur.path, cur.offset) or ""
    rotated = [
        p
        for p in shell.list_dir(cur.path.parent)
        if p != cur.path and p.name.startswith(cur.path.stem) and p.suffix == cur.path.suffix
    ]
    rotated.sort(key=lambda p: p.name)  # tetragon-<ISO time>.log sorts by time
    start = next(
        (i for i, p in enumerate(rotated) if (shell.file_ident(p) or (None,))[0] == cur.inode),
        None,
    )
    parts: list[str] = []
    if start is not None:
        parts.append(shell.read_text(rotated[start], cur.offset) or "")
        parts += [shell.read_text(p) or "" for p in rotated[start + 1 :]]
    parts.append(shell.read_text(cur.path) or "" if ident is not None else "")
    return "".join(parts)


def read_events(text: str) -> list[TetragonEvent]:
    """Parses JSON lines; skips partial/malformed lines and lines that are not objects."""
    events: list[TetragonEvent] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def docker_prefix(container_id: str) -> str:
    return container_id[:DOCKER_ID_LEN]


def _process(event: TetragonEvent, kind: str) -> dict[str, Any] | None:
    body = event.get(kind)
    if not isinstance(body, dict):
        return None
    proc = body.get("process")
    return proc if isinstance(proc, dict) else None


def _in_container(proc: dict[str, Any], container_id: str) -> bool:
    docker = proc.get("docker")
    return isinstance(docker, str) and bool(docker) and docker == docker_prefix(container_id)


def find_exec(events: list[TetragonEvent], container_id: str, marker: str) -> TetragonEvent | None:
    """The first process_exec in the container whose binary or arguments contain `marker`."""
    for ev in events:
        proc = _process(ev, "process_exec")
        if proc is None or not _in_container(proc, container_id):
            continue
        text = f"{proc.get('binary', '')} {proc.get('arguments', '')}"
        if marker in text:
            return ev
    return None


def find_container_exec(events: list[TetragonEvent], container_id: str) -> TetragonEvent | None:
    """The first process_exec attributed to the container, e.g. its entrypoint.

    runc's own re-exec (`/proc/self/fd/N`, left by every container start and `docker exec`) does
    not count: it shows that runc ran, not that a process of the container was seen.
    """
    for ev in events:
        proc = _process(ev, "process_exec")
        if proc is None or not _in_container(proc, container_id):
            continue
        if not str(proc.get("binary", "")).startswith("/proc/self/fd/"):
            return ev
    return None


def _connect_target(arg: Any) -> tuple[str, int] | None:
    if not isinstance(arg, dict):
        return None
    sa = arg.get("sockaddr_arg")
    if isinstance(sa, dict) and "addr" in sa:
        # IP connections only: an AF_UNSPEC connect BREAKS a UDP association (routine in glibc
        # address selection), AF_UNIX is a local socket — neither is a network event.
        if sa.get("family") not in (None, "AF_INET", "AF_INET6"):
            return None
        return str(sa["addr"]), int(sa.get("port", 0))
    sk = arg.get("sock_arg")
    if isinstance(sk, dict) and "daddr" in sk:
        return str(sk["daddr"]), int(sk.get("dport", 0))
    return None


def connect_targets(event: TetragonEvent) -> list[tuple[str, str, int]]:
    """(hook, ip, port) triples in a kprobe event; empty if it is not a connect hook."""
    body = event.get("process_kprobe")
    if not isinstance(body, dict) or body.get("function_name") not in CONNECT_HOOKS:
        return []
    hook = str(body["function_name"])
    out: list[tuple[str, str, int]] = []
    for arg in body.get("args") or []:
        target = _connect_target(arg)
        if target is not None:
            out.append((hook, *target))
    return out


def find_connect(events: list[TetragonEvent], container_id: str, ip: str, port: int) -> list[str]:
    """Names of the connect hooks that saw the container connect to `ip:port` (sorted)."""
    hooks: set[str] = set()
    for ev in events:
        proc = _process(ev, "process_kprobe")
        if proc is None or not _in_container(proc, container_id):
            continue
        for hook, addr, p in connect_targets(ev):
            if addr == ip and p == port:
                hooks.add(hook)
    return sorted(hooks)


OPEN_HOOK = "do_sys_openat2"
SECCOMP_HOOK = "__seccomp_filter"
FILE_HOOK = "security_file_permission"
MAY_WRITE = 2
MAY_READ = 4


def file_accesses(event: TetragonEvent) -> list[tuple[str, int]]:
    """(path, mask) from a security_file_permission event; empty for any other event."""
    body = event.get("process_kprobe")
    if not isinstance(body, dict) or body.get("function_name") != FILE_HOOK:
        return []
    path: str | None = None
    mask = 0
    for arg in body.get("args") or []:
        if not isinstance(arg, dict):
            continue
        fa = arg.get("file_arg")
        if isinstance(fa, dict) and fa.get("path"):
            path = str(fa["path"])
        elif "int_arg" in arg:
            mask = int(arg["int_arg"])
    return [(path, mask)] if path else []


def open_attempt(event: TetragonEvent) -> str | None:
    """The path of a do_sys_openat2 event: an open as the caller asked for it, whatever the result."""
    body = event.get("process_kprobe")
    if not isinstance(body, dict) or body.get("function_name") != OPEN_HOOK:
        return None
    for arg in body.get("args") or []:
        if isinstance(arg, dict) and arg.get("string_arg"):
            return str(arg["string_arg"])
    return None


def seccomp_denial(event: TetragonEvent) -> int | None:
    """The system call number of a __seccomp_filter event that refused the call (returned -1)."""
    body = event.get("process_kprobe")
    if not isinstance(body, dict) or body.get("function_name") != SECCOMP_HOOK:
        return None
    ret = body.get("return")
    if not isinstance(ret, dict) or ret.get("int_arg") != -1:
        return None
    for arg in body.get("args") or []:
        if isinstance(arg, dict) and "int_arg" in arg:
            return int(arg["int_arg"])
    return None


# Escape-related system calls by number, per machine (`uname -m`). A process under Rosetta makes
# arm64 calls, so the machine of the lab kernel is the one that counts. 428 and above are the
# same everywhere.
_NEW_MOUNT_API = {428: "open_tree", 429: "move_mount", 430: "fsopen", 432: "fsmount"}
ESCAPE_SYSCALLS: dict[str, dict[int, str]] = {
    "x86_64": {
        101: "ptrace",
        155: "pivot_root",
        165: "mount",
        175: "init_module",
        246: "kexec_load",
        272: "unshare",
        304: "open_by_handle_at",
        308: "setns",
        313: "finit_module",
        321: "bpf",
        **_NEW_MOUNT_API,
    },
    "aarch64": {
        40: "mount",
        41: "pivot_root",
        97: "unshare",
        104: "kexec_load",
        105: "init_module",
        117: "ptrace",
        265: "open_by_handle_at",
        268: "setns",
        273: "finit_module",
        280: "bpf",
        **_NEW_MOUNT_API,
    },
}
ESCAPE_SYSCALLS["arm64"] = ESCAPE_SYSCALLS["aarch64"]


def find_kprobe(
    events: list[TetragonEvent], container_id: str, function: str
) -> list[TetragonEvent]:
    """process_kprobe events of `function` in the container."""
    out = []
    for ev in events:
        proc = _process(ev, "process_kprobe")
        if proc is None or not _in_container(proc, container_id):
            continue
        if ev["process_kprobe"].get("function_name") == function:
            out.append(ev)
    return out


def find_file_access(events: list[TetragonEvent], container_id: str, path: str) -> list[int]:
    """Masks of the accesses to `path` in the container (in order)."""
    out: list[int] = []
    for ev in events:
        proc = _process(ev, "process_kprobe")
        if proc is None or not _in_container(proc, container_id):
            continue
        out.extend(m for p, m in file_accesses(ev) if p == path)
    return out
