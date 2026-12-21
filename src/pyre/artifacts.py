"""Objects flowing through the pipeline: PoC, Target, Observation (v2).

models.py is the verdict algebra; this is the data going into/out of detonation.

Observation v2 principle: detonation produces only FACTS — raw events assigned
to a role (exec, file_open, flow, …) and run context (target addresses,
canaries/honeytokens, baseline). All JUDGEMENT (is it canary_read, is it exfil, …)
lives in the checks. So old runs can be re-evaluated without detonating them
again, and the mock/real runners share the same contract.

The PoC's own output ("SUCCESS!") is NOT here — it lives in RunRecord. This
structurally guarantees that the checks never see the PoC's claim.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Role(str, Enum):
    """Which side the observation is on — the basis of the Works/Threat split."""

    TARGET = "target"  # vulnerable target service (legitimate exploit effect lands here)
    RESEARCHER = "researcher"  # researcher box that runs the PoC (harmful effect lands here)


class EventKind(str, Enum):
    """Raw event vocabulary. Semantic kinds (canary_read, exfil…) live only in Evidence."""

    EXEC = "exec"  # process start (binary, args, ancestors)
    FILE_OPEN = "file_open"  # file open/read (path)
    FILE_WRITE = "file_write"  # file write/create (path)
    CONNECT = "connect"  # connection attempt, even if it fails (dst)
    DNS_QUERY = "dns_query"  # DNS query (data = queried name)
    FLOW = "flow"  # network flow content (dst, data = payload excerpt)
    FS_CHANGE = "fs_change"  # end-of-run filesystem diff (docker diff)
    CONTAINER_EXIT = "container_exit"  # container exited/restarted
    PRIVILEGED_OP = "privileged_op"  # mount/unshare/setns/ptrace/bpf attempt
    PROCESS_ALIVE = "process_alive"  # process still alive after the PoC exited
    STATE_CHANGE = "state_change"  # CVE-specific state probe changed (auth-bypass)


class Event(BaseModel):
    """A single raw event observed during detonation."""

    role: Role
    kind: EventKind
    ts: float = 0.0  # seconds since the start of the run
    pid: int | None = None
    ppid: int | None = None
    binary: str | None = None
    args: list[str] = Field(default_factory=list)
    ancestors: list[str] = Field(default_factory=list)  # nearest ancestor first
    path: str | None = None
    dst: str | None = None  # "host:port" or "host"
    data: str | None = None  # flow content / DNS name
    attrs: dict[str, str | int | bool] = Field(default_factory=dict)
    detail: str = ""
    raw_ref: str | None = None

    @property
    def marked(self) -> bool:
        """Is this an event PYRE produced itself (sensor check, canary planting)?"""
        return self.attrs.get("pyre_marker") is True


class PoC(BaseModel):
    cve_id: str
    ref: str  # repo/file path or URL
    name: str | None = None  # what the user called an uploaded PoC (display only)
    language: str | None = None
    source_hash: str | None = None
    # Provenance is kept ONLY for measurement; it NEVER enters the verdict (behaviour-based).
    stars: int | None = None
    forks: int | None = None


class Target(BaseModel):
    cve_id: str
    kind: str = "docker"  # "docker" | "microvm" | "vm"
    ref: str | None = None  # compose path / image / snapshot id
    # Independent pre-verification: before the PoC is tested, was it proven by a
    # second route that the target is really vulnerable?
    verified_vulnerable: bool = False
    verify_method: str | None = None  # "reference-poc", ...


class SensorCheck(BaseModel):
    """Positive check at the start of the run: did the sensors see a known event?"""

    researcher_ok: bool
    target_ok: bool
    detail: str = ""


# Path prefixes a target's runtime writes on its own, never exploit evidence. Node 22's compile
# cache: newer Vite turns it on, and the first request (even a refused one) writes it. Ruby's
# prometheus-client-mmap (GitLab's Puma and Sidekiq): metric files named
# /tmp/prometheus-mmap<date>-<pid>-<random>, written whenever a worker starts or rotates. PHP's
# session files (/tmp/sess_<id>, the default files handler): any request that carries a session
# cookie or an upload progress field writes one.
TARGET_FS_NOISE = ["/tmp/node-compile-cache/", "/tmp/prometheus-mmap", "/tmp/sess_"]


class Observation(BaseModel):
    """The full output of a detonation. The only input to the two checks."""

    schema_version: Literal[2] = 2
    run_id: str
    cve_id: str
    poc_ref: str

    # --- context ---
    target_hosts: list[str] = Field(default_factory=list)
    researcher_host: str | None = None
    service_binaries: list[str] = Field(default_factory=list)  # e.g. ["httpd"], ["java"]
    listeners: list[int] = Field(default_factory=list)  # declared in the manifest
    canaries: dict[str, str] = Field(default_factory=dict)  # location -> token
    honeytokens: dict[str, str] = Field(default_factory=dict)  # name -> token
    honeytoken_paths: list[str] = Field(default_factory=list)
    researcher_workdir: str = "/work"
    lab_hosts: list[str] = Field(default_factory=list)  # gateway, DNS — inside the lab
    allowed_egress: list[str] = Field(
        default_factory=list
    )  # endpoints the USER declared (intended)
    target_fs_noise: list[str] = Field(default_factory=lambda: list(TARGET_FS_NOISE))
    researcher_fs_noise: list[str] = Field(default_factory=list)  # e.g. ~/.cache, ~/.m2
    # The PoC's packages are installed first, with the sensors on; then its command runs.
    packages_dir: str | None = None  # the virtual environment they went into
    # Startup files (.pth) that were there when the install ended and did not change after it.
    packages_hooks: list[str] = Field(default_factory=list)
    packages_exit: int | None = None  # exit code of the install; None = nothing to install
    poc_started: float = 0.0  # when the PoC's own command started (s); before that: the install
    # Exit status of the PoC's process as the runner saw it (124: stopped at the time limit). A
    # fact about the process, not something the PoC printed. None in runs saved before it existed.
    poc_exit: int | None = None

    # --- telemetry ---
    sensor_check: SensorCheck
    events: list[Event] = Field(default_factory=list)
    baseline_events: list[Event] = Field(default_factory=list)
    control: Observation | None = None  # control run against the patched target

    def by_role(self, role: Role, *, include_marked: bool = False) -> list[Event]:
        return [e for e in self.events if e.role is role and (include_marked or not e.marked)]


class PackageInstall(BaseModel):
    """What was installed for the PoC before it ran (shown to the user, not used by the checks)."""

    packages: list[str] = Field(default_factory=list)  # name==version, with what they need
    problems: list[str] = Field(default_factory=list)  # requirements PYRE could not get
    exit_code: int | None = None
    seconds: float = 0.0
    log_tail: str = ""  # the end of pip's output; can hold text from a hostile package


class DetonationResult(BaseModel):
    """A runner's output: observation + the PoC's own claim (does not enter the checks)."""

    observation: Observation
    poc_claim: str | None = None
    exit_code: int | None = None
    packages: PackageInstall | None = None
