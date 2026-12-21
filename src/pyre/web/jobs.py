"""Small in-memory job list for long jobs (doctor, bring up/tear down target,
detonation, VM start, sync).

Each job runs in its own thread; output lines are appended to `lines` and the SSE
endpoint streams them to the browser. Detonation lines are event JSON; the browser
draws them as a stage bar and live telemetry. When the job finishes, if there is a
`link` the browser goes there (e.g. the run's verdict page). If the server restarts,
the list is emptied.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Literal

from .labclient import CommandResult

JobKind = Literal[
    "doctor",
    "clean_check",
    "judge",
    "code_review",
    "ctf_build",
    "ctf_up",
    "ctf_down",
    "target_up",
    "target_down",
    "detonate",
    "play",
    "vm_start",
    "lab_sync",
    "lab_create",
    "lab_install",
    "lab_reset",
    "testbed_check",
    "testbed_run",
    "setup_lab",
    "sweep",
]
JobStatus = Literal["running", "done", "failed"]
MAX_JOBS = 50
_MAX_LINES = 5000

KIND_LABEL: dict[str, str] = {
    "doctor": "Lab check",
    "target_up": "Bring up target",
    "target_down": "Tear down target",
    "detonate": "Detonation",
    "play": "Replay",
    "vm_start": "Start lab VM",
    "lab_sync": "Sync code to lab",
    "lab_create": "Create the lab",
    "lab_install": "Install lab software",
    "lab_reset": "Reset the lab",
    "clean_check": "Clean check",
    "judge": "LLM panel",
    "code_review": "Code review",
    "ctf_build": "CTF challenge",
    "ctf_up": "Start CTF machine",
    "ctf_down": "Stop CTF machine",
    "testbed_check": "Testbed check",
    "testbed_run": "Testbed run",
    "setup_lab": "Setup lab test",
    "sweep": "Version sweep",
}


@dataclass
class Job:
    id: str
    kind: JobKind
    title: str
    cve: str | None = None
    started: float = field(default_factory=time.time)
    finished: float | None = None
    status: JobStatus = "running"
    lines: list[str] = field(default_factory=list)
    result: CommandResult | None = None
    link: str | None = None  # page to go to when the job finishes
    error: str | None = None  # short error to show the user

    @property
    def seconds(self) -> float:
        return (self.finished or time.time()) - self.started

    @property
    def label(self) -> str:
        return KIND_LABEL.get(self.kind, self.kind)


class JobIO:
    """The job's two channels to the world: output lines and the link to go to when done."""

    def __init__(self, registry: JobRegistry, job: Job) -> None:
        self._registry = registry
        self._job = job

    def line(self, text: str) -> None:
        self._registry._add_line(self._job, text)

    def link(self, url: str) -> None:
        self._job.link = url

    def fail(self, message: str) -> None:
        self._job.error = message


Work = Callable[[JobIO], CommandResult]


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._cond = threading.Condition()

    def start(self, kind: JobKind, title: str, work: Work, *, cve: str | None = None) -> Job:
        job = Job(id=secrets.token_hex(8), kind=kind, title=title, cve=cve)
        with self._cond:
            self._jobs[job.id] = job
            self._trim()
        threading.Thread(target=self._run, args=(job, work), daemon=True).start()
        return job

    def running(self) -> list[Job]:
        return [j for j in self.list() if j.status == "running"]

    def get(self, job_id: str) -> Job | None:
        with self._cond:
            return self._jobs.get(job_id)

    def list(self) -> list[Job]:
        with self._cond:
            return sorted(self._jobs.values(), key=lambda j: j.started, reverse=True)

    def latest(self, kind: JobKind, *, cve: str | None = None) -> Job | None:
        return next(
            (j for j in self.list() if j.kind == kind and (cve is None or j.cve == cve)), None
        )

    def wait(self, job_id: str, timeout: float = 10.0) -> Job | None:
        """Wait until the job finishes (for tests and simple clients)."""
        deadline = time.monotonic() + timeout
        with self._cond:
            job = self._jobs.get(job_id)
            while job is not None and job.status == "running":
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._cond.wait(left)
            return job

    def follow(self, job_id: str, *, keepalive: float = 15.0) -> Iterator[str | None]:
        """Yield lines in order; `None` while waiting (keepalive). Stops when the job ends."""
        sent = 0
        while True:
            with self._cond:
                job = self._jobs.get(job_id)
                if job is None:
                    return
                if sent >= len(job.lines) and job.status == "running":
                    self._cond.wait(keepalive)
                new = job.lines[sent:]
                sent += len(new)
                running = job.status == "running"
            if new:
                yield from new
            elif running:
                yield None
            if not running and not new:
                return

    def _add_line(self, job: Job, line: str) -> None:
        with self._cond:
            if len(job.lines) < _MAX_LINES:
                job.lines.append(line)
            self._cond.notify_all()

    def _run(self, job: Job, work: Work) -> None:
        io = JobIO(self, job)
        try:
            result = work(io)
        except Exception as exc:  # noqa: BLE001 — the job thread must never die silently
            result = CommandResult(1, "", f"unexpected error: {type(exc).__name__}: {exc}")
        with self._cond:
            job.result = result
            job.finished = time.time()
            job.status = "done" if result.ok and job.error is None else "failed"
            if job.status == "failed" and job.error is None:
                job.error = result.error_text()
            self._cond.notify_all()

    def _trim(self) -> None:
        done = sorted(
            (j for j in self._jobs.values() if j.status != "running"), key=lambda j: j.started
        )
        while len(self._jobs) > MAX_JOBS and done:
            del self._jobs[done.pop(0).id]
