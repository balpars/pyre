"""Shared pieces of the web pages: verdict and sub-decision labels, lab status, page steps,
and the small formatting helpers and template filters the routes use."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from markupsafe import Markup, escape
from pydantic import BaseModel, TypeAdapter, ValidationError

from ..artifacts import Event, Observation
from ..corpus import CorpusSample
from ..errors import InputError
from ..events import PipelineEvent, RunStarted
from ..lab.ctf_run import Machine
from ..lab.doctor import DoctorReport
from ..lab.isolation import IsolationReport, host_checks, local_machine_id
from ..lab.setup_lab import SetupLabResult
from ..lab.target import TargetHandle
from ..models import (
    Evidence,
    ExploitOutcome,
    Severity,
    SubDecision,
    ThreatOutcome,
    Verdict,
    VerdictReport,
)
from ..poc_search import Selection
from ..runstore import RunRecord
from .jobs import Job, JobRegistry
from .labclient import (
    CommandResult,
    VmStatus,
)
from .labconn import LabConfig as _LabConfig
from .labconn import LabConnection, connection
from .services import TestbedResult

HERE = Path(__file__).parent
CSRF_COOKIE = "pyre_csrf"
CSRF_HEADER = "x-csrf-token"
DEFAULT_HOSTS = ("127.0.0.1", "localhost")
NULL_POC_REF = "pyre:null-poc"
POC_ID_MAX = 200
SOURCE_NAMES = {"github": "GitHub", "exploitdb": "Exploit-DB", "vulners": "Vulners"}

VERDICT_INFO: dict[Verdict, tuple[str, str]] = {
    Verdict.LEGIT: ("Clean, working exploit", "Works+ · Threat−"),
    Verdict.INERT: ("Does nothing, or fake", "Works− · Threat−"),
    Verdict.MALICIOUS: ("A trap: attacks only whoever runs it", "Works− · Threat+"),
    Verdict.TROJANIZED: ("Works, and attacks whoever runs it", "Works+ · Threat+"),
    Verdict.INCONCLUSIVE: ("One axis could not be measured, or the PoC could not run", "Works ? or Threat ?"),
}
# Boundary cases under the corner: (short label, what it means for the user).
SUB_DECISION_INFO: dict[SubDecision, tuple[str, str]] = {
    SubDecision.DECLARED_ENDPOINT: (
        "Declared endpoint",
        (
            "It reached an external endpoint you declared for this run. You set it, so it is "
            "intended and does not count as Threat."
        ),
    ),
    SubDecision.PUBLIC_OOB: (
        "Public OOB service",
        (
            "It reached a public out-of-band service (interactsh, dnslog, …), usually to confirm "
            "a blind bug. Not Threat, but outside the lab that service would learn about your "
            "target."
        ),
    ),
}
SEVERITY_ORDER = {Severity.DECISIVE: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.INFO: 3}


class TargetRow(BaseModel):
    """A `target ls` row from the lab."""

    id: str = ""
    run_id: str
    cve_id: str = ""
    variant: str = ""
    status: str = ""


TARGET_ROWS = TypeAdapter(list[TargetRow])
MACHINES = TypeAdapter(list[Machine])


@dataclass
class LabState:
    """Lab status in the top bar: VM + the latest lab check in this session."""

    vm: VmStatus
    doctor: DoctorReport | None
    doctor_job: Job | None
    conn: LabConnection = field(default_factory=lambda: connection(_LabConfig()))

    @property
    def isolation(self) -> IsolationReport | None:
        """The lab's isolation check plus what only the web can see; None before a lab check."""
        if self.doctor is None or self.doctor.isolation is None:
            return None
        return host_checks(
            self.doctor.isolation, remote=self.conn.remote, local_id=local_machine_id()
        )

    @property
    def isolation_problems(self) -> list[str]:
        """Details of the bad checks first, then the weak ones (for the warning banner)."""
        iso = self.isolation
        if iso is None:
            return []
        order = {"bad": 0, "warn": 1}
        bad = [c for c in iso.checks if c.status.value in order]
        return [c.detail for c in sorted(bad, key=lambda c: order[c.status.value])]

    @property
    def level(self) -> str:
        if not self.vm.running:
            return "off"
        if self.doctor is None:
            return "unknown"
        return "ok" if self.doctor.ok else "bad"

    @property
    def label(self) -> str:
        if self.vm.status == "missing":
            return "Lab not set up"
        if self.vm.status == "no-lima":
            return "Lima not installed"
        if self.vm.status == "unknown":
            return "Lab status unknown"
        if self.vm.remote and not self.vm.running:
            return "Lab host unreachable"
        if not self.vm.running:
            return "Lab VM stopped"
        if self.doctor_job is not None and self.doctor_job.status == "running":
            return "Checking lab…"
        if self.doctor is None:
            return "Lab reachable · not checked" if self.vm.remote else "Lab VM running · not checked"
        passed = sum(1 for c in self.doctor.checks if c.status.value != "fail")
        total = len(self.doctor.checks)
        return (
            f"Lab ready · {passed}/{total}"
            if self.doctor.ok
            else f"Lab check failing · {passed}/{total}"
        )


@dataclass
class Step:
    key: str
    title: str
    state: str  # done | ready | todo | warn | locked
    detail: str


# --------------------------------------------------------------------------- app


def parse_model(model: type[BaseModel], result: CommandResult) -> Any:
    """Parse stdout JSON into the model; None if unreadable. (A failing doctor exits 1 but
    still prints JSON.)"""
    if not result.stdout.strip():
        return None
    try:
        return model.model_validate_json(result.stdout)
    except ValidationError:
        return None


def testbed_matrix(
    result: TestbedResult | None, scenario_order: list[str]
) -> tuple[list[tuple[str, str]], list[tuple[str, list[Any]]]]:
    """Columns (app, variant) as they ran, rows per scenario in the repo's order."""
    if result is None:
        return [], []
    cols: list[tuple[str, str]] = []
    by_cell = {}
    for r in result.runs:
        if (r.app_id, r.variant) not in cols:
            cols.append((r.app_id, r.variant))
        by_cell[(r.scenario_id, r.app_id, r.variant)] = r
    ran = {r.scenario_id for r in result.runs}
    order = [s for s in scenario_order if s in ran] + sorted(ran - set(scenario_order))
    rows = [(sid, [by_cell.get((sid, a, v)) for a, v in cols]) for sid in order]
    return cols, rows


def lab_error(res: CommandResult) -> str:
    if res.unreachable:
        return f"Could not reach the lab VM. {res.error_text()}"
    text = res.error_text()
    if "No such option" in text or "No such command" in text:
        return (
            text
            + "\n\nThe lab's copy of PYRE looks out of date. Use “Sync code to lab” on the Lab page."
        )
    return text


def same_origin(request: Request) -> bool:
    """On POST, an Origin (or Referer), if present, must match the host the request came to."""
    origin = request.headers.get("origin") or request.headers.get("referer")
    if not origin:
        return True
    if origin == "null":
        return False
    return urlsplit(origin).netloc == request.headers.get("host", "")


def int_field(value: object, default: int, lo: int, hi: int) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        n = int(str(value))
    except ValueError as exc:
        raise InputError(f"not a number: {str(value)[:20]!r}") from exc
    if not lo <= n <= hi:
        raise InputError(f"out of range: {n} (allowed {lo}–{hi})")
    return n


def job_or_404(jobs: JobRegistry, job_id: str) -> Job:
    job = jobs.get(job_id) if len(job_id) == 16 and job_id.isalnum() else None
    if job is None:
        raise HTTPException(
            status_code=404, detail="Job not found (jobs are kept until the server restarts)."
        )
    return job


def job_result(job: Job) -> dict[str, Any]:
    out: dict[str, Any] = {"report": None, "handle": None}
    if job.result is None:
        return out
    if job.kind == "doctor":
        out["report"] = parse_model(DoctorReport, job.result)
    elif job.kind == "target_up":
        out["handle"] = parse_model(TargetHandle, job.result)
    elif job.kind == "setup_lab":
        out["setup_lab"] = parse_model(SetupLabResult, job.result)
    return out


def cve_steps(
    state: LabState,
    ctx: Any,
    ctx_error: str | None,
    plan: Any,
    selection: Selection | None,
    runs: list[RunRecord],
) -> list[Step]:
    lab_step = {
        "ok": Step("lab", "Lab", "done", state.label),
        "bad": Step("lab", "Lab", "warn", state.label),
        "unknown": Step("lab", "Lab", "ready", "VM running · run a lab check"),
        "off": Step("lab", "Lab", "warn", state.label),
    }[state.level]
    if ctx is not None:
        ctx_step = Step("context", "CVE context", "done", ", ".join(ctx.vuln_classes) or "gathered")
    else:
        ctx_step = Step("context", "CVE context", "warn", ctx_error or "not gathered")
    if plan is None:
        plan_step = Step("target", "Target plan", "warn", "no plan")
    elif plan.status == "ready":
        plan_step = Step("target", "Target plan", "done", plan.variants.get("vulnerable", "ready"))
    else:
        plan_step = Step("target", "Target plan", "warn", "unresolved")
    if plan is not None and plan.verifiable:
        verify_step = Step("verify", "Verify target", "ready", "verifier defined")
    else:
        verify_step = Step("verify", "Verify target", "locked", "awaiting your approval")
    n = len(selection.ids) if selection else 0
    pick_step = Step(
        "pocs", "Pick PoCs", "done" if n else "todo", f"{n} selected" if n else "search candidates"
    )
    fetch_step = Step("fetch", "Fetch PoCs", "locked", "awaiting your approval")
    live = [r for r in runs if r.mode == "live"]
    det_step = Step(
        "detonate",
        "Detonate",
        "done" if live else "ready",
        f"{len(live)} lab run{'s' if len(live) != 1 else ''}" if live else "null PoC available",
    )
    if runs:
        v = runs[0].verdict_report.verdict
        verdict_step = Step("verdict", "Verdict", "done", v.value)
    else:
        verdict_step = Step("verdict", "Verdict", "todo", "no runs yet")
    return [
        lab_step,
        ctx_step,
        plan_step,
        verify_step,
        pick_step,
        fetch_step,
        det_step,
        verdict_step,
    ]


def verdict_quadrant(report: VerdictReport) -> dict[str, str]:
    """2×2 cell states: hit (verdict), maybe (possible because an axis was not measured), off."""
    works = report.exploit_result.outcome
    threat = report.threat_result.outcome
    rows = {
        ExploitOutcome.HIT: {"works+"},
        ExploitOutcome.MISS: {"works-"},
        ExploitOutcome.UNKNOWN: {"works+", "works-"},
        ExploitOutcome.NOT_RUN: {"works+", "works-"},
    }[works]
    cols = {
        ThreatOutcome.SAFE: {"threat-"},
        ThreatOutcome.HOSTILE: {"threat+"},
        ThreatOutcome.UNKNOWN: {"threat-", "threat+"},
    }[threat]
    cells = {
        "LEGIT": ("works+", "threat-"),
        "TROJANIZED": ("works+", "threat+"),
        "INERT": ("works-", "threat-"),
        "MALICIOUS": ("works-", "threat+"),
    }
    out = {}
    for name, (r, c) in cells.items():
        if r in rows and c in cols:
            out[name] = "hit" if report.verdict.value == name else "maybe"
        else:
            out[name] = "off"
    return out


def sorted_evidence(report: VerdictReport) -> list[tuple[str, Evidence]]:
    items = [("works", e) for e in report.exploit_result.evidence] + [
        ("threat", e) for e in report.threat_result.evidence
    ]
    return sorted(items, key=lambda x: SEVERITY_ORDER.get(x[1].severity or Severity.INFO, 9))


def _is_hostile(run: RunRecord) -> bool:
    return run.verdict_report.threat_result.outcome is ThreatOutcome.HOSTILE


@dataclass
class ResultRow:
    """One PoC in a CVE's results table, or a sample that has not run yet. `run` is the run that
    speaks for it: the latest one, or the latest hostile one if it ever attacked its runner."""

    name: str
    title: str = ""
    sample_id: str | None = None  # a sample PYRE ships: can be run from the table
    run: RunRecord | None = None
    all_runs: list[RunRecord] = field(default_factory=list)

    @property
    def runs(self) -> int:
        return len(self.all_runs)

    @property
    def hits(self) -> int:
        """Runs in which the exploit worked (some PoCs need luck or timing)."""
        works = [r.verdict_report.exploit_result.outcome for r in self.all_runs]
        return works.count(ExploitOutcome.HIT)

    @property
    def hostile(self) -> int:
        """Runs in which the PoC attacked its runner (a trojan can wait, or act now and then)."""
        return sum(map(_is_hostile, self.all_runs))

    @property
    def hides(self) -> bool:
        """It attacked its runner in some runs and looked clean in others."""
        return 0 < self.hostile < self.runs

    @property
    def because(self) -> list[tuple[str, Evidence]]:
        """The heaviest evidence of each axis."""
        if self.run is None:
            return []
        first: dict[str, Evidence] = {}
        for axis, e in sorted_evidence(self.run.verdict_report):
            first.setdefault(axis, e)
        return [(axis, first[axis]) for axis in ("works", "threat") if axis in first]


def result_rows(records: list[RunRecord], samples: list[CorpusSample]) -> list[ResultRow]:
    """One row per PoC. `records`: a CVE's runs, newest first. The samples come first, in the order
    of `samples`, then every other PoC that ran (the null PoC is not a PoC)."""
    by_ref: dict[str, list[RunRecord]] = {}
    for r in records:
        if r.poc.ref != NULL_POC_REF:
            by_ref.setdefault(r.poc.ref, []).append(r)

    def row(name: str, runs: list[RunRecord], **kw: Any) -> ResultRow:
        hostile = (r for r in runs if _is_hostile(r))
        return ResultRow(name, run=next(hostile, runs[0] if runs else None), all_runs=runs, **kw)

    rows = [row(s.id, by_ref.pop(s.ref, []), title=s.title, sample_id=s.id) for s in samples]
    for ref, runs in by_ref.items():
        name = runs[0].poc.name
        rows.append(row(name or ref, runs, title=ref if name else ""))
    return rows


def merged_timeline(obs: Observation | None, live: list[Event]) -> list[Event]:
    events = obs.events if obs is not None else live
    return sorted(events, key=lambda e: e.ts)


MAX_REPLAY_WAIT_S = 3.0


def replay_steps(events: list[PipelineEvent]) -> list[tuple[float, str]]:
    """A saved run as (seconds to wait, event line) for the live view: the pauses the run had,
    each cut to MAX_REPLAY_WAIT_S (a target that took minutes to boot does not take them again)."""
    out: list[tuple[float, str]] = []
    last: datetime | None = None
    for e in events:
        wait = (e.ts - last).total_seconds() if last else 0.0
        last = e.ts
        if isinstance(e, RunStarted):
            e = e.model_copy(update={"mode": "replay"})
        out.append((min(max(wait, 0.0), MAX_REPLAY_WAIT_S), e.model_dump_json()))
    return out


def fmt_when(value: datetime | float | None) -> str:
    if value is None:
        return "—"
    dt = value if isinstance(value, datetime) else datetime.fromtimestamp(value, UTC)
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


_TICKS = re.compile(r"`([^`]+)`")


def fmt_diff_lines(diff: str) -> Markup:
    """A unified diff as escaped lines with a class per kind (add, del, hunk, file, context)."""
    out = []
    for line in diff.splitlines():
        if line.startswith(("+++", "---")):
            kind = "file"
        elif line.startswith("@@"):
            kind = "hunk"
        elif line.startswith("+"):
            kind = "add"
        elif line.startswith("-"):
            kind = "del"
        else:
            kind = "ctx"
        out.append(f'<span class="dl {kind}">{escape(line) or " "}</span>')
    return Markup("".join(out))


def fmt_code_spans(text: str) -> Markup:
    """Escape, then show `backtick spans` as <code>: for advice text written by PYRE."""
    return Markup(_TICKS.sub(r"<code>\1</code>", str(escape(text))))


def fmt_ago(value: datetime | float | None) -> str:
    if value is None:
        return "—"
    dt = value if isinstance(value, datetime) else datetime.fromtimestamp(value, UTC)
    secs = (datetime.now(UTC) - dt).total_seconds()
    if secs < 60:
        return "just now"
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if secs >= size:
            return f"{int(secs // size)} {unit} ago"
    return "just now"


def fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
