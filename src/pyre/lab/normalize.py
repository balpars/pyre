"""Normalizer — turns a run's raw data (RawRun) into Observation events. PURE.

Versioned (`NORMALIZER_VERSION`): since the raw data is kept under `raw/`, old
runs can be reprocessed with a new normalizer. The normalizer produces only FACTS
(raw event kinds); judgements such as "canary read" or "exfiltration" live in the checks.

Sources and mapping:
  Tetragon process_exec            → EXEC (ancestor chain from exec IDs)
  security_file_permission          → FILE_WRITE (write mask) / FILE_OPEN
  security_socket_connect, tcp_connect → CONNECT
  mount/unshare/setns/ptrace/bpf/finit_module → PRIVILEGED_OP
  gateway tcp / dns                 → FLOW (with the original destination) / DNS_QUERY
  pcap (lab-internal flows only)    → FLOW (with the sender's role)
  docker diff (after PoC − before)  → FS_CHANGE
  container state, processes still alive → CONTAINER_EXIT, PROCESS_ALIVE

Marked events: the orchestrator's own processes (sensor check, canary planting)
are linked by exec ID; a PoC that prints the same text does NOT count as marked.
"""

from __future__ import annotations

import posixpath
import shlex
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from ..artifacts import Event, EventKind, Role
from . import tetragon
from .content import payload_text, tls_sni
from .gateway import GatewayRecord
from .pcap import TcpFlow

NORMALIZER_VERSION = 3  # 2: gzip members decompressed into FLOW data; 3: TLS facts on FLOW
_PRIV_OPS = ("mount", "unshare", "setns", "ptrace", "bpf", "finit_module")


class ContainerInfo(BaseModel):
    id: str
    role: Role
    ip: str


class RawRun(BaseModel):
    """Raw data of one detonation; stored as `raw/raw.json` (pcaps separately)."""

    run_id: str
    t0: datetime  # PoC start; event times are relative to it
    window_start: datetime  # start of collection, baseline included
    containers: list[ContainerInfo]
    marked_exec_ids: list[str] = Field(default_factory=list)
    machine: str = ""  # `uname -m` of the lab kernel; names system call numbers (seccomp events)
    tetragon: list[dict[str, Any]] = Field(default_factory=list)
    gateway: list[GatewayRecord] = Field(default_factory=list)
    diff_before: dict[str, list[str]] = Field(default_factory=dict)  # cid -> docker diff lines
    diff_after: dict[str, list[str]] = Field(default_factory=dict)
    exits: dict[str, dict[str, Any]] = Field(
        default_factory=dict
    )  # cid -> {running, exit_code, restarts}
    alive: list[dict[str, Any]] = Field(default_factory=list)  # {pid, binary, args, listen_port}
    pcaps: list[str] = Field(default_factory=list)  # file names under raw/
    normalizer_version: int = NORMALIZER_VERSION


def _ts(raw: RawRun, iso: str | None) -> float:
    if not iso:
        return 0.0
    try:
        t = datetime.fromisoformat(iso)
    except ValueError:
        return 0.0
    return round((t - raw.t0).total_seconds(), 3)


def _args(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


class _Ctx:
    def __init__(self, raw: RawRun) -> None:
        self.raw = raw
        self.by_prefix = {tetragon.docker_prefix(c.id): c for c in raw.containers}
        self.by_ip = {c.ip: c for c in raw.containers}
        self.marked = set(raw.marked_exec_ids)
        # exec_id -> (binary, parent_exec_id): for the ancestor chain
        self.procs: dict[str, tuple[str, str | None]] = {}
        for ev in raw.tetragon:
            body = ev.get("process_exec")
            if isinstance(body, dict):
                p = body.get("process") or {}
                if p.get("exec_id"):
                    self.procs[p["exec_id"]] = (str(p.get("binary", "")), p.get("parent_exec_id"))
                parent = body.get("parent") or {}
                if parent.get("exec_id") and parent["exec_id"] not in self.procs:
                    self.procs[parent["exec_id"]] = (
                        str(parent.get("binary", "")),
                        parent.get("parent_exec_id"),
                    )

    def container(self, proc: dict[str, Any]) -> ContainerInfo | None:
        d = proc.get("docker")
        return self.by_prefix.get(d) if isinstance(d, str) else None

    def ancestors(self, exec_id: str | None, limit: int = 8) -> list[str]:
        out: list[str] = []
        cur = self.procs.get(exec_id or "", ("", None))[1]
        seen: set[str] = set()
        while cur and cur not in seen and len(out) < limit:
            seen.add(cur)
            binary, parent = self.procs.get(cur, ("", None))
            if not binary:
                break
            out.append(binary)
            cur = parent
        return out

    def is_marked(self, proc: dict[str, Any]) -> bool:
        """Is the process, or one of its ancestors, a marked exec of the orchestrator?"""
        cur: str | None = proc.get("exec_id")
        seen: set[str] = set()
        while cur and cur not in seen:
            if cur in self.marked:
                return True
            seen.add(cur)
            cur = self.procs.get(cur, ("", None))[1]
        return False


def normalize(raw: RawRun, flows: list[TcpFlow] | None = None) -> tuple[list[Event], list[Event]]:
    """Returns: (run events [t0 and after], baseline events [before t0])."""
    ctx = _Ctx(raw)
    events: list[Event] = []
    events += _from_tetragon(ctx)
    events += _from_gateway(ctx)
    events += _from_flows(ctx, flows or [])
    events += _from_diff(ctx)
    events += _from_state(ctx)
    events.sort(key=lambda e: e.ts)
    run = [e for e in events if e.ts >= 0]
    baseline = [e for e in events if e.ts < 0]
    return run, baseline


def _from_tetragon(ctx: _Ctx) -> list[Event]:
    out: list[Event] = []
    seen: set[tuple[Any, ...]] = set()
    for ev in ctx.raw.tetragon:
        ts = _ts(ctx.raw, ev.get("time"))
        if (body := ev.get("process_exec")) and isinstance(body, dict):
            proc = body.get("process") or {}
            c = ctx.container(proc)
            if c is None or _is_runtime_noise(proc):
                continue
            e = Event(
                role=c.role,
                kind=EventKind.EXEC,
                ts=ts,
                pid=proc.get("pid"),
                binary=proc.get("binary"),
                args=_args(str(proc.get("arguments", ""))),
                ancestors=ctx.ancestors(proc.get("exec_id")),
                raw_ref=f"tetragon:{proc.get('exec_id', '')}",
            )
            if ctx.is_marked(proc):
                e.attrs["pyre_marker"] = True
            out.append(e)
            continue
        body = ev.get("process_kprobe")
        if not isinstance(body, dict):
            continue
        proc = body.get("process") or {}
        c = ctx.container(proc)
        if c is None:
            continue
        fn = str(body.get("function_name", ""))
        common: dict[str, Any] = {
            "role": c.role,
            "ts": ts,
            "pid": proc.get("pid"),
            "binary": proc.get("binary"),
            "ancestors": ctx.ancestors(proc.get("exec_id")),
            "raw_ref": f"tetragon:{proc.get('exec_id', '')}",
        }
        marked = ctx.is_marked(proc)
        new: list[Event] = []
        for path, mask in tetragon.file_accesses(ev):
            kind = EventKind.FILE_WRITE if mask & tetragon.MAY_WRITE else EventKind.FILE_OPEN
            new.append(Event(kind=kind, path=path, **common))
        for _hook, addr, port in tetragon.connect_targets(ev):
            new.append(Event(kind=EventKind.CONNECT, dst=f"{addr}:{port}", **common))
        attempt = tetragon.open_attempt(ev)
        if attempt:  # the open as it was asked for; it may have failed (read-only, no such file)
            new.append(
                Event(kind=EventKind.FILE_OPEN, path=attempt, attrs={"attempt": True}, **common)
            )
        op = next((o for o in _PRIV_OPS if fn.endswith(f"sys_{o}")), None)
        if op:
            new.append(Event(kind=EventKind.PRIVILEGED_OP, detail=op, attrs={"op": op}, **common))
        nr = tetragon.seccomp_denial(ev)
        if nr is not None:
            # Refused by the seccomp profile before the system call ran. Only escape-related
            # calls count; runtimes probe others (clone3, ...) as a matter of routine.
            op = tetragon.ESCAPE_SYSCALLS.get(ctx.raw.machine, {}).get(nr)
            if op:
                blocked: dict[str, str | int | bool] = {"op": op, "blocked_by": "seccomp"}
                new.append(Event(kind=EventKind.PRIVILEGED_OP, detail=op, attrs=blocked, **common))
        for e in new:
            key = (e.role, e.kind, e.pid, e.path, e.dst, e.detail)
            if key in seen:
                continue  # same process, same file/destination over and over: once is enough
            seen.add(key)
            if marked:
                e.attrs["pyre_marker"] = True
            out.append(e)
    return out


def _is_runtime_noise(proc: dict[str, Any]) -> bool:
    """The container runtime's own processes (e.g. `runc init`, which starts a `docker exec`,
    shows up inside the container as `/proc/self/fd/N init`)."""
    binary = str(proc.get("binary", ""))
    return binary.startswith("/proc/self/fd/") and str(proc.get("arguments", "")) == "init"


def _from_gateway(ctx: _Ctx) -> list[Event]:
    out: list[Event] = []
    t0 = ctx.raw.t0.timestamp()
    for rec in ctx.raw.gateway:
        c = ctx.by_ip.get(rec.src_ip or "")
        if c is None:
            continue
        ts = round(rec.ts - t0, 3)
        if rec.kind == "dns":
            out.append(
                Event(
                    role=c.role,
                    kind=EventKind.DNS_QUERY,
                    ts=ts,
                    data=rec.qname,
                    detail=f"DNS {rec.qtype or ''} {rec.qname}",
                    raw_ref="gateway",
                )
            )
        else:
            flow = Event(
                role=c.role,
                kind=EventKind.FLOW,
                ts=ts,
                dst=rec.orig_dst,
                data=payload_text(rec.payload),
                detail="captured by gateway",
                raw_ref="gateway",
            )
            # A terminated connection carries the request in clear text; otherwise the payload
            # is the raw ClientHello and only the name the client asked for can be read.
            sni = rec.sni or (None if rec.tls == "terminated" else tls_sni(rec.payload))
            if rec.tls == "terminated":
                flow.attrs["tls"] = "terminated"
                flow.detail = "captured by gateway (TLS terminated: the client did not verify)"
            elif sni or rec.tls == "failed":
                flow.attrs["tls"] = "not terminated"
                flow.detail = "captured by gateway (TLS, content not seen)"
            if sni:
                flow.attrs["tls_sni"] = sni.lower()
                flow.detail = f"{flow.detail[:-1]}; server name {sni.lower()})"
            out.append(flow)
    return out


def _from_flows(ctx: _Ctx, flows: list[TcpFlow]) -> list[Event]:
    """Only flows with a lab container at both ends (external traffic is in the gateway log)."""
    out: list[Event] = []
    t0 = ctx.raw.t0.timestamp()
    for f in flows:
        src = ctx.by_ip.get(f.src.rpartition(":")[0])
        dst = ctx.by_ip.get(f.dst.rpartition(":")[0])
        if src is None or dst is None:
            continue
        out.append(
            Event(
                role=src.role,
                kind=EventKind.FLOW,
                ts=round(f.first_ts - t0, 3),
                dst=f.dst,
                data=payload_text(f.data),
                detail=f"{src.role.value} → {dst.role.value}",
                raw_ref="pcap",
            )
        )
    return out


def _from_diff(ctx: _Ctx) -> list[Event]:
    out: list[Event] = []
    for c in ctx.raw.containers:
        before = set(ctx.raw.diff_before.get(c.id, []))
        for line in ctx.raw.diff_after.get(c.id, []):
            if line in before or len(line) < 3:
                continue
            change, _, path = line.partition(" ")
            out.append(
                Event(
                    role=c.role,
                    kind=EventKind.FS_CHANGE,
                    ts=0.0,
                    path=path,
                    attrs={"change": change},
                    raw_ref="docker-diff",
                )
            )
    return out


def _from_state(ctx: _Ctx) -> list[Event]:
    out: list[Event] = []
    for c in ctx.raw.containers:
        st = ctx.raw.exits.get(c.id)
        if st and (not st.get("running", True) or int(st.get("restarts", 0)) > 0):
            out.append(
                Event(
                    role=c.role,
                    kind=EventKind.CONTAINER_EXIT,
                    ts=0.0,
                    attrs={k: v for k, v in st.items() if isinstance(v, (str, int, bool))},
                    detail="container stopped or restarted",
                )
            )
    researcher = next((c for c in ctx.raw.containers if c.role is Role.RESEARCHER), None)
    if researcher is not None:
        for p in ctx.raw.alive:
            attrs: dict[str, str | int | bool] = {}
            if p.get("listen_port") is not None:
                attrs["listen_port"] = int(p["listen_port"])
            out.append(
                Event(
                    role=Role.RESEARCHER,
                    kind=EventKind.PROCESS_ALIVE,
                    ts=0.0,
                    pid=p.get("pid"),
                    binary=p.get("binary"),
                    args=[str(a) for a in p.get("args", [])],
                    attrs=attrs,
                    detail=f"alive after PoC: {posixpath.basename(str(p.get('binary', '')))}",
                )
            )
    return out
