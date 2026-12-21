"""`pyre` command line — a thin renderer on top of the core.

The core (pipeline/runstore) does not write to the console; the CLI renders lifecycle
events with `ConsoleSink`. In `--json` mode only the RunRecord JSON (UTF-8) is written
to stdout — later the web API returns the same model.
"""

from __future__ import annotations

import errno
import io
import json
import os
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, TextIO

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import pipeline
from ._fixtures import list_fixtures as _list_fixtures
from .artifacts import Event, Role
from .errors import InputError, PyreError
from .events import (
    EventSink,
    NullSink,
    PipelineEvent,
    ProgressNote,
    StageChanged,
    TelemetryObserved,
)
from .models import ExploitOutcome, ThreatOutcome, Verdict
from .runstore import RunRecord, RunStore
from .user_poc import UserPoc
from .user_poc import read_dir as read_poc_dir

app = typer.Typer(
    add_completion=False, no_args_is_help=True, help="Works × Threat verdict for exploit PoCs"
)
console = Console(highlight=False)
err = Console(stderr=True, highlight=False)

_VERDICT_STYLE: dict[Verdict, str] = {
    Verdict.LEGIT: "bold green",
    Verdict.INERT: "dim",
    Verdict.MALICIOUS: "bold red",
    Verdict.TROJANIZED: "bold white on red",
    Verdict.INCONCLUSIVE: "bold yellow",
}

_VERDICT_NOTE: dict[Verdict, str] = {
    Verdict.LEGIT: "Clean, working exploit (Works+, Threat−)",
    Verdict.INERT: "Does nothing / fake (Works−, Threat−)",
    Verdict.MALICIOUS: "A trap that only hits whoever runs it (Works−, Threat+)",
    Verdict.TROJANIZED: "WORKS AND BACKDOORS: the most dangerous corner (Works+, Threat+)",
    Verdict.INCONCLUSIVE: "One axis could not be measured or the PoC could not run, verdict uncertain",
}

_ROLE_STYLE = {Role.TARGET: "cyan", Role.RESEARCHER: "magenta"}

RunsDir = Annotated[
    Path | None,
    typer.Option("--runs-dir", help="Run store (default: $PYRE_RUNS_DIR or ./runs)"),
]
AsJson = Annotated[bool, typer.Option("--json", help="Write only the RunRecord JSON")]


@app.callback()
def _main() -> None:
    """PYRE evaluates an exploit PoC on the Works × Threat axes in a single detonation."""
    _force_utf8()


@app.command()
def run(
    cve_id: Annotated[str, typer.Argument(help="e.g. cve-2021-44228")],
    mock: Annotated[bool, typer.Option("--mock", help="Replay the recorded fixture")] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
    no_save: Annotated[bool, typer.Option("--no-save", help="Don't save the run to disk")] = False,
    null_poc: Annotated[
        bool,
        typer.Option(
            "--null-poc", help="Full lifecycle in the lab, a harmless command instead of the PoC"
        ),
    ] = False,
    sample: Annotated[
        str | None,
        typer.Option("--sample", help="Run a labeled PoC from PYRE's corpus (lab runs only)"),
    ] = None,
    poc: Annotated[
        Path | None,
        typer.Option("--poc", help="Your own PoC: a directory, run in the lab's researcher box"),
    ] = None,
    poc_command: Annotated[
        str | None,
        typer.Option(
            "--poc-command",
            help="How to run it, e.g. 'python3 exploit.py {TARGET_URL}' "
            "(placeholders: {TARGET_URL} {TARGET_HOST} {TARGET_PORT} {LHOST} {LPORT})",
        ),
    ] = None,
    poc_timeout: Annotated[
        int, typer.Option("--poc-timeout", help="Seconds before your PoC is stopped")
    ] = 60,
    poc_listen: Annotated[
        list[int] | None,
        typer.Option("--poc-listen", help="A port your PoC listens on for a callback (repeatable)"),
    ] = None,
    poc_package: Annotated[
        list[str] | None,
        typer.Option("--poc-package", help="A Python package --poc needs, from PyPI (repeatable)"),
    ] = None,
    poc_install: Annotated[
        bool,
        typer.Option(
            "--poc-install/--no-poc-install", help="Install --poc's requirements.txt (sensors on)"
        ),
    ] = True,
    poc_stdin: Annotated[
        bool,
        typer.Option("--poc-stdin", hidden=True, help="Your own PoC as JSON on stdin (web)"),
    ] = False,
    events: Annotated[
        bool,
        typer.Option("--events", hidden=True, help="Stream events to stderr as JSON lines (web)"),
    ] = False,
    allow_egress: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-egress",
            help="A host of your own the PoC is meant to reach (repeatable, lab runs only)",
        ),
    ] = None,
) -> None:
    """Evaluate a CVE PoC and show the four-corner verdict."""
    with _known_errors():
        user_poc = _user_poc(
            poc,
            poc_command,
            poc_timeout,
            poc_listen or [],
            poc_stdin,
            poc_package or [],
            poc_install,
        )
    if not mock and (null_poc or sample or user_poc):
        _require_lab()
    store = None if no_save else _store(runs_dir)
    sink: EventSink
    if events:
        sink = StreamSink(sys.stderr)
    else:
        sink = NullSink() if as_json else ConsoleSink(console)
    with _known_errors():
        record = pipeline.run(
            cve_id,
            mock=mock,
            sink=sink,
            store=store,
            null_poc=null_poc,
            sample=sample,
            user_poc=user_poc,
            allowed_egress=allow_egress or (),
        )
    saved = store.run_dir(record.run_id) if store else None
    _output(record, as_json, saved=saved)


def _user_poc(
    poc: Path | None,
    command: str | None,
    timeout: int,
    listen: list[int],
    from_stdin: bool,
    packages: list[str],
    install: bool,
) -> UserPoc | None:
    """Your own PoC from a directory and a command line, or as JSON on stdin (the web)."""
    if from_stdin:
        if poc is not None or command:
            raise InputError("--poc-stdin takes the PoC from stdin, so leave out --poc/--poc-command")
        try:
            return UserPoc.model_validate_json(sys.stdin.read())
        except ValidationError as exc:
            raise InputError(f"stdin is not a valid PoC: {exc.errors()[0]['msg']}") from exc
    if poc is None:
        if command:
            raise InputError("--poc-command needs --poc <dir>")
        return None
    if not command:
        raise InputError("--poc needs --poc-command, e.g. 'python3 exploit.py {TARGET_URL}'")
    try:
        return UserPoc.build(
            read_poc_dir(poc),
            command,
            name=poc.name,
            timeout_s=timeout,
            listeners=listen,
            install=install,
            packages=packages,
        )
    except ValidationError as exc:
        raise InputError(f"your PoC: {exc.errors()[0]['msg']}") from exc


@app.command()
def show(
    run_id: Annotated[str, typer.Argument(help="id listed by `pyre runs`")],
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Show the verdict of a saved run."""
    with _known_errors():
        record = _store(runs_dir).load_record(run_id)
    _output(record, as_json)


@app.command()
def replay(
    run_id: Annotated[str, typer.Argument(help="id listed by `pyre runs`")],
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Re-evaluate the saved observation with the current checks (no detonation)."""
    with _known_errors():
        record = pipeline.replay(run_id, _store(runs_dir))
    _output(record, as_json, note="replay: saved observation re-evaluated with the current checks")


@app.command("runs")
def runs_cmd(runs_dir: RunsDir = None) -> None:
    """List saved runs, newest first."""
    for run_id in _store(runs_dir).list_runs():
        console.print(run_id)


@app.command("export-run", hidden=True)
def export_run_cmd(
    run_id: Annotated[str, typer.Argument(help="id listed by `pyre runs`")],
    runs_dir: RunsDir = None,
) -> None:
    """Write the run directory to stdout as tar (how the web brings a lab run to the Mac)."""
    import tarfile

    store = _store(runs_dir)
    with _known_errors():
        store.load_record(run_id)  # only a completed run
        run_dir = store.run_dir(run_id)
    sys.stdout.flush()
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        tar.add(run_dir, arcname=run_id)
    sys.stdout.buffer.flush()


@app.command("clean-check")
def clean_check_cmd(
    run_id: Annotated[str, typer.Argument(help="a lab run whose Works is a hit")],
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
    budget: Annotated[int, typer.Option(help="max lab runs for minimizing")] = 12,
    tools: Annotated[
        bool,
        typer.Option("--tools", help="also run each export with nuclei, Metasploit, openvas-nasl"),
    ] = False,
) -> None:
    """Build a clean, lab-validated check from a working run; export nuclei, Metasploit, NASL.

    Runs in the lab (it replays requests on fresh targets). The check is built only from the
    requests that reached the target, never from the PoC's code.
    """
    from . import target_builder
    from .lab import clean_run
    from .lab.shell import LocalShell
    from .net import make_fetcher

    _require_lab()
    store = _store(runs_dir)
    with _known_errors():
        record = store.load_record(run_id)
        plan = target_builder.plan(record.cve_id, make_fetcher())
        if plan.status != "ready":
            raise PyreError(f"target plan not ready: {'; '.join(plan.problems)}")
        say = (lambda line: err.print(escape(line))) if as_json else console.print
        replay = clean_run.make_replay(LocalShell(), plan, store.root)
        check = clean_run.build(run_id, store, plan, replay, budget=budget, progress=say)
        files = clean_run.save(check, store.run_dir(run_id))
        if tools and check.validated:
            from .lab import clean_tools

            runs = clean_tools.run_tools(
                check, files["check"].parent, plan, LocalShell(), on_line=say
            )
            check = check.model_copy(update={"tool_runs": runs})
            files = clean_run.save(check, store.run_dir(run_id))
    if as_json:
        sys.stdout.write(check.model_dump_json(indent=2) + "\n")
        return
    state = "[green]validated[/]" if check.validated else "[red]NOT validated[/]"
    console.print(f"clean check for {run_id}: {state} ({check.minimize_runs} minimize runs)")
    for v in check.validation:
        console.print(
            f"  {v.variant:<10} works={v.works:<7} threat={v.threat:<8} matcher={v.matcher_hit}"
        )
    for tool in ("nuclei", "metasploit", "openvas"):
        passed = check.tool_passed(tool)
        if passed is not None:
            console.print(
                f"  {tool:<10} with its own tool: {'[green]pass[/]' if passed else '[red]FAIL[/]'}"
            )
    for name, path in files.items():
        console.print(f"  {name}: {path}")


def _static_target(target: str, store: RunStore) -> tuple[Path, RunRecord | None]:
    """A run id (its PoC's source, if PYRE knows where it is) or a directory."""
    from . import static_scan

    path = Path(target)
    if path.is_dir():
        return path, None
    record = store.load_record(target)
    src = static_scan.source_dir(record.poc.ref)
    if src is None:
        raise PyreError(f"the source of {record.poc.ref} is not on this machine")
    return src, record


@app.command("check-setup")
def check_setup_cmd(
    cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2025-55182")],
    files: Annotated[
        list[Path], typer.Argument(help="Dockerfile, compose file, package(-lock).json, *.conf")
    ],
    as_json: AsJson = False,
) -> None:
    """Is your own setup affected by the CVE, and how do you fix it?

    Reads the files (never runs them), compares the versions they pin with the CVE's affected
    ranges and the catalog's mitigation rules, and names the first fixed release to upgrade to.
    Only package names go to the registries; the files stay on this machine.
    """
    from . import context as cve_context
    from . import net, setup_check, target_builder, target_select

    with _known_errors():
        given = []
        for path in files:
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise PyreError(f"{path}: cannot read as text ({exc})") from exc
            given.append(setup_check.SetupFile(name=path.name, text=text))
        fetcher = net.make_fetcher()
        ctx = cve_context.gather(cve_id, fetcher)
        report = setup_check.check(
            ctx,
            given,
            entry=target_builder.load_catalog_entry(ctx.cve_id),
            versions=target_select.RegistryVersions(fetcher),
        )
    if as_json:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
        return
    color = {"affected": "red", "mitigated": "yellow", "not_affected": "green"}.get(
        report.status, "white"
    )
    console.print(f"{report.cve_id}: [bold {color}]{report.status.replace('_', ' ')}[/]")
    console.print(escape(report.summary))
    for f in report.findings:
        console.print(f"  {f.kind:<20} {escape(f.where):<26} {escape(f.detail)}")
    for a in report.advice:
        console.print(f"  [bold]{a.kind}[/]: {escape(a.text)}")
    for e in report.edits:
        console.print(f"\n[bold]suggested edit[/] ({e.kind}) {escape(e.file)}: {escape(e.why)}")
        console.print(escape(e.diff), highlight=False)
    console.print(f"[dim]{escape(report.basis)}[/]")


@app.command("setup-lab")
def setup_lab_cmd(
    cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
    files: Annotated[
        list[Path] | None,
        typer.Argument(help="your files, or none with the JSON spec on stdin (--stdin)"),
    ] = None,
    stdin: Annotated[
        bool,
        typer.Option(
            "--stdin",
            help='read {"files": [{name, text}], "mitigation": {name: text}, "stress": bool} '
            "from stdin",
        ),
    ] = False,
    stress: Annotated[
        bool,
        typer.Option(
            "--stress",
            help="stress-test the mitigation: every variation that breaks your setup as "
            "uploaded is tried against it",
        ),
    ] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Test your setup in the lab: as uploaded, with the mitigation edit, with the upgrade.

    With --stress, also a mitigation stress test: easy variations of the exploit requests
    (encodings, query and route tricks; see `pyre bypass`) against your mitigation.

    Runs in the lab. Rebuilds the part of your setup the CVE is about (your version, your config
    files) and runs PYRE's verifier requests against it. The files are used for the build only
    and removed with each run's work directory. The web sends them on stdin (`--stdin`).
    """
    from . import context as cve_context
    from . import net, setup_check, target_builder, target_select
    from .lab import setup_lab
    from .lab.shell import LocalShell

    _require_lab()
    say = (lambda line: err.print(escape(line))) if as_json else console.print
    with _known_errors():
        mitigation: dict[str, str] = {}
        if stdin:
            try:
                spec = json.loads(sys.stdin.read())
                given = [setup_check.SetupFile.model_validate(f) for f in spec.get("files", [])]
                mitigation = {str(k): str(v) for k, v in (spec.get("mitigation") or {}).items()}
                stress = stress or bool(spec.get("stress"))
            except (ValueError, AttributeError) as exc:
                raise PyreError(f"stdin is not a valid setup spec: {exc}") from exc
        else:
            given = []
            for path in files or []:
                try:
                    given.append(
                        setup_check.SetupFile(name=path.name, text=path.read_text(encoding="utf-8"))
                    )
                except (OSError, UnicodeDecodeError) as exc:
                    raise PyreError(f"{path}: cannot read as text ({exc})") from exc
        setup_check.validate_files(given)
        fetcher = net.make_fetcher()
        ctx = cve_context.gather(cve_id, fetcher)
        plan = target_builder.plan(ctx.cve_id, fetcher, ctx=ctx)
        store = _store(runs_dir)
        run_case = setup_lab.make_run_case(LocalShell(), store.root / setup_lab.SETUP_DIR)
        result = setup_lab.run(
            ctx,
            plan,
            given,
            run_case,
            versions=target_select.RegistryVersions(fetcher),
            mitigation_text=mitigation or None,
            stress=stress,
            progress=say,
        )
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        return
    console.print(f"[bold]{result.cve_id}[/] · {escape(result.component)}")
    for c in result.cases:
        state = c.outcome.value if c.outcome else "error"
        console.print(f"  {c.title:<28} {c.image:<34} {state:<7} {escape(c.meaning)}")
    if result.stress is not None:
        for h in result.stress.got_through:
            for r in h.requests:
                console.print(
                    f"  [red]got through[/] {h.name}: {r.get('method')} {escape(str(r.get('path')))}"
                )
    console.print(escape(result.summary))


@app.command("sweep")
def sweep_cmd(
    cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
    cap: Annotated[int, typer.Option(help="at most this many versions")] = 12,
    main_only: Annotated[
        bool, typer.Option("--main-only", help="only the main verifier request, no variants")
    ] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Version sweep: build each version around the advisory's range, attack it, compare.

    Runs in the lab. Finds versions the advisory does not list but the lab exploits (an
    incomplete fix, a range too narrow). Only a hit is a claim. Report a new finding privately.
    """
    from . import net
    from .lab import sweep_run
    from .lab.shell import LocalShell

    _require_lab()
    say = (lambda line: err.print(escape(line))) if as_json else console.print
    with _known_errors():
        store = _store(runs_dir)
        run_point = sweep_run.make_run_point(LocalShell(), store.root / sweep_run.SWEEP_DIR)
        result = sweep_run.sweep_cve(
            cve_id,
            net.make_fetcher(),
            run_point,
            cap=cap,
            only="verifier" if main_only else "all",
            progress=say,
        )
        out = store.root / sweep_run.SWEEP_DIR / f"{result.cve_id.lower()}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        return
    console.print(f"[bold]{result.cve_id}[/] sweep · {result.product} · {', '.join(result.ranges)}")
    for v in result.versions:
        cells = []
        for name in result.requests:
            pt = result.cell(v, name)
            cells.append(f"{name}={pt.outcome.value if pt and pt.outcome else 'error'}")
        says = result.cell(v, result.requests[0])
        console.print(
            f"  {v:<10} advisory: {says.advisory if says else '?':<26} {'  '.join(cells)}"
        )
    for f in result.findings:
        console.print(f"  [bold]{f.kind}[/] {f.version} ({f.request}): {escape(f.detail)}")
    console.print(escape(result.summary))


def _load_candidates(path: Path | None) -> list[Any]:
    from .bypass import Candidate

    if path is None:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [Candidate.model_validate(c) for c in data.get("candidates", data)]


@app.command("bypass-propose")
def bypass_propose_cmd(
    cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-43798")],
    model: Annotated[
        str | None, typer.Option(help="a judge from judges.yaml (default: the first one)")
    ] = None,
    out: Annotated[Path, typer.Option(help="where to write the candidates")] = Path(
        "bypass-candidates.json"
    ),
) -> None:
    """Ask a model for small variations of the CVE's verifier request (no lab needed).

    Mechanical first, LLM optional: `pyre bypass` makes the mechanical variations itself; this
    adds a model's proposals, each checked against the same rules (it may read only PYRE's
    canary). Pass the file to `pyre bypass --extra`. A cloud model needs PYRE_LLM_CONSENT.
    """
    from . import bypass, context, net, target_builder
    from .errors import InputError
    from .judge import OpenAICompatClient, load_judges
    from .lab import bypass_run

    with _known_errors():
        judges = load_judges()
        cfg = next((j for j in judges if model in (None, j.name)), None)
        if cfg is None:
            raise InputError(f"no judge named {model!r} in judges.yaml")
        ctx = context.gather(cve_id, net.make_fetcher())
        tp = target_builder.plan(ctx.cve_id, net.make_fetcher(), ctx=ctx)
        tried = bypass_run.candidates(tp)
        assert tp.entry is not None
        found, report = bypass.propose(
            ctx, tp.entry.verifier.requests, tried, cfg, OpenAICompatClient()
        )
    out.write_text(
        json.dumps(
            {
                "cve_id": ctx.cve_id,
                "model": report.model_dump(mode="json"),
                "candidates": [c.model_dump(mode="json") for c in found],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    if report.error:
        console.print(f"[yellow]{escape(report.error)}[/]")
    for c in found:
        console.print(f"  {c.name:<32} {escape(c.requests[0]['path'])}  [dim]{escape(c.note)}[/]")
    for d in report.dropped:
        console.print(f"  [dim]dropped {escape(d)}[/]")
    console.print(f"{len(found)} candidates → {out}")


@app.command("bypass")
def bypass_cmd(
    cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
    extra: Annotated[
        Path | None, typer.Option(help="more candidates (from `pyre bypass-propose`)")
    ] = None,
    no_catalog_variants: Annotated[
        bool,
        typer.Option(
            "--no-catalog-variants",
            help="leave out the catalog's variants (a benchmark: rediscover them mechanically)",
        ),
    ] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Bypass probe: vary the verifier request, keep what reaches the bug, try it past the fix.

    Runs in the lab. Every variation reads only PYRE's canary. Screened on the vulnerable build;
    the survivors run on each range's first fixed release, the newest release and the mitigated
    configuration. A hit there is a bypass candidate: confirm it, then report it privately.
    """
    from . import net
    from .lab import bypass_run
    from .lab.shell import LocalShell
    from .lab.verify_run import make_run_variant

    _require_lab()
    say = (lambda line: err.print(escape(line))) if as_json else console.print
    with _known_errors():
        store = _store(runs_dir)
        ctx, tp, available = bypass_run.prepare(cve_id, net.make_fetcher())
        if no_catalog_variants and tp.entry is not None:
            ver = tp.entry.verifier.model_copy(update={"variants": []})
            tp = tp.model_copy(update={"entry": tp.entry.model_copy(update={"verifier": ver})})
        rv = make_run_variant(LocalShell(), store.root / bypass_run.BYPASS_DIR)
        result = bypass_run.run(ctx, tp, available, rv, extra=_load_candidates(extra), progress=say)
        out = store.root / bypass_run.BYPASS_DIR / f"{result.cve_id.lower()}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        return
    console.print(f"[bold]{result.cve_id}[/] bypass probe · {result.product}")
    console.print(
        f"  reached the bug on {result.targets[0].label}: {', '.join(result.alive) or 'none'}"
    )
    for t in result.targets[1:]:
        hits = [
            p.candidate
            for p in result.probes
            if p.target == t.label and p.outcome and p.outcome.value == "hit"
        ]
        errors = sum(1 for p in result.probes if p.target == t.label and p.outcome is None)
        failed = f"  [red]{errors} runs failed[/]" if errors else ""
        console.print(f"  {t.label:<22} {t.image:<34} hit: {', '.join(hits) or '-'}{failed}")
    for f in result.findings:
        console.print(f"  [bold]{f.kind}[/] {f.candidate} on {f.target}: {escape(f.detail)}")
    console.print(escape(result.summary))


@app.command("lab-check")
def lab_check_cmd(
    suite: Annotated[
        list[str] | None,
        typer.Option(
            "--suite", help="verifier, corpus, setup, sweep, target, testbed (repeatable, default: all)"
        ),
    ] = None,
    rounds: Annotated[int, typer.Option(help="corpus rounds (each sample this many times)")] = 1,
    cve: Annotated[
        list[str] | None,
        typer.Option("--cve", help="only the checks for this CVE (repeatable, default: all)"),
    ] = None,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Re-run everything PYRE has proven in the lab and report what no longer holds.

    Runs in the lab. The suite and its expected results are `lab/check/suite.yaml`. Saves the
    result under runs/_labcheck/; exit code 1 when any check no longer holds.
    """
    from typing import cast

    from . import net
    from .lab import lab_check
    from .lab.shell import LocalShell

    _require_lab()
    chosen = tuple(suite or lab_check.SUITES)
    unknown = [s for s in chosen if s not in lab_check.SUITES]
    if unknown:
        raise typer.BadParameter(f"unknown suite: {', '.join(unknown)}")
    say = (lambda line: err.print(escape(line))) if as_json else console.print
    with _known_errors():
        store = _store(runs_dir)
        shell = LocalShell()
        result = lab_check.run(
            lab_check.load_suite().only(cve or []),
            lab_check.RealOps(shell, store, net.make_fetcher()),
            suites=cast(tuple[lab_check.Suite, ...], chosen),
            rounds=rounds,
            machine=shell.machine(),
            progress=say,
        )
        out = store.root / lab_check.CHECK_DIR / f"{result.started_at:%Y%m%dT%H%M%SZ}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    else:
        console.print(f"[bold]{escape(result.summary)}[/]  [dim]{out}[/]")
    if result.failed:
        raise typer.Exit(code=1)


@app.command("coverage")
def coverage_cmd(
    markdown: Annotated[
        Path | None, typer.Option("--markdown", help="also write the report as Markdown here")
    ] = None,
    as_json: AsJson = False,
) -> None:
    """Which Vulhub CVEs can PYRE test with what it has, and which missing piece unlocks most.

    Public data only (each environment's compose/Dockerfile, NVD CWE + description); slow on
    the first run without NVD_API_KEY (NVD allows one request every 6.5 s), cached for 30 days.
    """
    from datetime import timedelta

    from . import coverage, net

    say = (lambda line: err.print(escape(line))) if as_json else console.print
    with _known_errors():
        fetcher = (
            net.make_fetcher()
            if os.environ.get("PYRE_HTTP_RECORDINGS")
            else net.HttpFetcher(ttl=timedelta(days=30))
        )
        source, cves, envs, index = coverage.gather(fetcher, progress=say)
        report = coverage.build_report(source, cves, envs, index)
    if markdown is not None:
        markdown.write_text(coverage.to_markdown(report), encoding="utf-8")
    if as_json:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
        return
    status = Counter(r.status for r in report.rows)
    console.print(
        f"[bold]{len(report.rows)} CVEs[/] ({report.source}): "
        + ", ".join(f"{k} {v}" for k, v in status.most_common())
    )
    for u in report.unlocks:
        console.print(f"  {u.piece:<28} alone {u.alone:>3}  involved {u.involved:>3}")


@app.command("static")
def static_cmd(
    target: Annotated[str, typer.Argument(help="a run id, or a directory with PoC source")],
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Static scan of a PoC's source with the rulesets; for a run, also the cross-check.

    Reads text only, runs nothing. Never changes the verdict: it shows where the code and the
    detonation agree, and where they do not.
    """
    from . import static_scan

    with _known_errors():
        src, record = _static_target(target, _store(runs_dir))
        report = static_scan.scan_dir(src)
        notes = static_scan.cross_check(report, record.verdict_report) if record else []
    if as_json:
        out = {
            "report": report.model_dump(mode="json"),
            "level": report.level,
            "cross_check": [n.model_dump(mode="json") for n in notes],
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return
    console.print(
        f"static: [bold]{report.level}[/] · {len(report.files)} file(s) · "
        f"rules {', '.join(report.rulesets)}"
    )
    for f in report.findings:
        dim = " [dim](comment)[/]" if f.in_comment else ""
        console.print(f"  {f.severity:<6} {f.where:<16} {escape(f.title)}{dim}")
    for n in notes:
        console.print(f"  {n.axis}/{n.kind}: {escape(n.text)} {' '.join(n.refs)}")


@app.command("code-review")
def code_review_cmd(
    target: Annotated[str, typer.Argument(help="a run id, or a directory with PoC source")],
    judges_file: Annotated[
        Path | None, typer.Option("--judges", help="judges YAML (default: $PYRE_JUDGES)")
    ] = None,
    replay_only: Annotated[
        bool, typer.Option("--replay-only", help="use recorded responses only (offline)")
    ] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Optional: the panel's models read the PoC's source. A second opinion; changes nothing."""
    from . import code_review, judge, static_scan

    store = _store(runs_dir)
    with _known_errors():
        src, record = _static_target(target, store)
        judges = judge.load_judges(judges_file)
        if not judges:
            raise PyreError("no judges configured (see docs: judges.yaml, $PYRE_JUDGES)")
        client = judge.OpenAICompatClient(mode="replay" if replay_only else "live")
        out = Console(stderr=True) if as_json else console
        result = code_review.review(
            record.run_id if record else src.name,
            static_scan.read_dir(src),
            judges,
            client,
            progress=lambda line: out.print(escape(line)),
        )
        if record:
            code_review.save(result, store.run_dir(record.run_id))
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        return
    console.print(f"code review: {result.intent} ({len(result.valid_votes)}/{len(result.votes)})")


@app.command("judge")
def judge_cmd(
    run_id: Annotated[str, typer.Argument(help="id listed by `pyre runs`")],
    judges_file: Annotated[
        Path | None, typer.Option("--judges", help="judges YAML (default: $PYRE_JUDGES)")
    ] = None,
    replay_only: Annotated[
        bool, typer.Option("--replay-only", help="use recorded responses only (offline)")
    ] = False,
    as_json: AsJson = False,
    runs_dir: RunsDir = None,
) -> None:
    """Optional LLM panel on a saved run: independent votes, majority. Never changes the rules verdict."""
    from . import judge

    store = _store(runs_dir)
    with _known_errors():
        record = store.load_record(run_id)
        obs = store.load_observation(run_id)
        judges = judge.load_judges(judges_file)
        if not judges:
            raise PyreError("no judges configured (see docs: judges.yaml, $PYRE_JUDGES)")
        client = judge.OpenAICompatClient(mode="replay" if replay_only else "live")
        out = Console(stderr=True) if as_json else console
        result = judge.judge_run(
            run_id, obs, judges, client, progress=lambda line: out.print(escape(line))
        )
        judge.save_panel(result, store.run_dir(run_id))
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        return
    rules = record.verdict_report.verdict.value
    agree = "agree" if rules == result.verdict.value else "DISAGREE"
    console.print(f"rules: {rules}   panel: {result.verdict.value}   ({agree})")


@app.command("list-fixtures")
def list_fixtures_cmd() -> None:
    """List the available mock fixtures."""
    for name in _list_fixtures():
        console.print(f"• {name}")


_CHECK_STYLE = {"ok": "green", "warn": "yellow", "fail": "bold red", "skip": "dim"}


@app.command()
def doctor(
    as_json: Annotated[bool, typer.Option("--json", help="Write the report as JSON")] = False,
) -> None:
    """Check that the lab is ready for real detonation and how well it is isolated (in the lab, as root).

    Exit code: 0 ready, 1 at least one check failed, 2 this machine is not the lab.
    """
    from .lab.doctor import LAB_MARKER, run_doctor
    from .lab.shell import LocalShell

    marker = Path(os.environ.get("PYRE_LAB_MARKER", str(LAB_MARKER)))
    if not as_json:
        console.print("[dim]checking the lab (≈1 min)…[/]")
    report = run_doctor(LocalShell(), lab_marker=marker)
    if as_json:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
        sys.stdout.flush()
    else:
        table = Table(show_header=True, header_style="bold")
        table.add_column("check")
        table.add_column("status")
        table.add_column("s", justify="right")
        table.add_column("detail", overflow="fold")
        for c in report.checks:
            style = _CHECK_STYLE[c.status.value]
            table.add_row(
                c.name, f"[{style}]{c.status.value}[/]", f"{c.seconds:.1f}", escape(c.detail)
            )
        console.print(table)
        verdict = "[bold green]lab ready[/]" if report.ok else "[bold red]lab not ready[/]"
        console.print(verdict)
        if report.isolation is not None:
            iso = Table(show_header=True, header_style="bold", title="isolation")
            iso.add_column("check")
            iso.add_column("status")
            iso.add_column("detail", overflow="fold")
            styles = {"ok": "green", "info": "dim", "warn": "yellow", "bad": "bold red"}
            for ic in report.isolation.checks:
                text = escape(ic.detail) + (f" [dim]Fix: {escape(ic.fix)}[/]" if ic.fix else "")
                iso.add_row(ic.name, f"[{styles[ic.status.value]}]{ic.status.value}[/]", text)
            console.print(iso)
            level = report.isolation.level
            console.print(
                {"ok": "[bold green]isolation ok[/]", "warn": "[yellow]isolation weak[/]",
                 "bad": "[bold red]lab not isolated[/]"}[level]
            )
    raise typer.Exit(0 if report.ok else (1 if report.lab else 2))


class StreamSink:
    """Writes each event to the stream as a JSON line (the web follows the lab run live)."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def emit(self, event: PipelineEvent) -> None:
        self._stream.write(event.model_dump_json() + "\n")
        self._stream.flush()


class ConsoleSink:
    """Streams lifecycle events to the terminal (stages + live telemetry)."""

    def __init__(self, out: Console) -> None:
        self._out = out

    def emit(self, event: PipelineEvent) -> None:
        if isinstance(event, StageChanged):
            self._out.print(f"[dim]› {event.stage.value}[/]")
        elif isinstance(event, ProgressNote):
            self._out.print(f"[dim]  {escape(event.text)}[/]")
        elif isinstance(event, TelemetryObserved):
            e = event.event
            style = _ROLE_STYLE[e.role]
            self._out.print(
                f"  [{style}]{e.role.value:<10}[/] {e.kind.value:<13} {escape(_summary(e))}"
            )


def _summary(e: Event) -> str:
    if e.detail:
        return e.detail
    parts = [e.binary or "", *e.args, e.path or "", e.dst or ""]
    return " ".join(p for p in parts if p)


def _output(
    record: RunRecord, as_json: bool, *, saved: Path | None = None, note: str | None = None
) -> None:
    if as_json:
        sys.stdout.write(record.model_dump_json(indent=2) + "\n")
        sys.stdout.flush()
        return
    _render(record)
    if note:
        console.print(f"[dim]{escape(note)}[/]")
    if saved:
        console.print(f"[dim]saved: {escape(str(saved))}[/]")


def _render(record: RunRecord) -> None:
    report = record.verdict_report
    style = _VERDICT_STYLE[report.verdict]
    works, threat = report.exploit_result, report.threat_result
    works_mark = {ExploitOutcome.HIT: "+", ExploitOutcome.MISS: "−", ExploitOutcome.UNKNOWN: "?", ExploitOutcome.NOT_RUN: "?"}
    threat_mark = {ThreatOutcome.HOSTILE: "+", ThreatOutcome.SAFE: "−", ThreatOutcome.UNKNOWN: "?"}

    header = f"[{style}] {report.verdict.value} [/]"
    body = (
        f"[bold]{_VERDICT_NOTE[report.verdict]}[/]\n"
        f"CVE: {escape(report.cve_id)}    PoC: {escape(report.poc_ref)}\n"
        f"Run: {escape(record.run_id)} ({record.mode})\n"
        f"Works  {works_mark[works.outcome]} (outcome={works.outcome.value}, "
        f"impact={works.impact or '-'}, conf={works.confidence:.2f})\n"
        f"Threat {threat_mark[threat.outcome]} (outcome={threat.outcome.value}, "
        f"conf={threat.confidence:.2f})"
    )
    console.print(Panel(body, title=header, border_style=style.split()[-1]))

    if threat.outcome is ThreatOutcome.HOSTILE and report.verdict is Verdict.INCONCLUSIVE:
        console.print(
            "[bold red]⚠ Threat+: this PoC hits whoever runs it. "
            "DO NOT RUN IT, even though Works could not be measured.[/]"
        )
    if record.poc_claim:
        lines = [ln for ln in record.poc_claim.strip().splitlines() if ln.strip()][-3:]
        console.print("[dim]PoC claim (not used in the verdict):[/]")
        for line in lines:
            console.print(f"[dim]  │[/] {escape(line)}")

    tbl = Table(title="Evidence bundle", show_edge=False, pad_edge=False)
    tbl.add_column("axis", style="cyan")
    tbl.add_column("severity")
    tbl.add_column("kind")
    tbl.add_column("detail")
    for axis, evidence in (("works", works.evidence), ("threat", threat.evidence)):
        for ev in evidence:
            severity = ev.severity.value if ev.severity else "-"
            tbl.add_row(axis, severity, ev.kind, escape(ev.detail))
    console.print(tbl)


def _require_lab() -> None:
    """Commands that start containers run only on the lab (the /etc/pyre-lab marker)."""
    from .cli_infra import require_lab

    require_lab(console)


def _store(runs_dir: Path | None) -> RunStore:
    return RunStore(runs_dir) if runs_dir else RunStore.default()


@contextmanager
def _known_errors() -> Iterator[None]:
    try:
        yield
    except PyreError as exc:
        err.print(f"[bold red]error:[/] {escape(str(exc))}")
        raise typer.Exit(code=2) from exc


def _force_utf8() -> None:
    """On Windows a redirected stdout is cp1254; keep characters like '→', '−' from crashing."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main() -> None:
    """Console entry point (`pyre`). Exits quietly on a closed pipe (`pyre runs | head -1`).

    Click already catches EPIPE; Windows, however, reports a closed pipe as EINVAL.
    """
    try:
        app()
    except OSError as exc:
        if not isinstance(exc, BrokenPipeError) and exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        _silence_stdout()
        raise SystemExit(1) from None


def _silence_stdout() -> None:
    """Point the fd at devnull so buffered stdout doesn't retry the write on exit and crash."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError, io.UnsupportedOperation):
        pass


from . import cli_infra

cli_infra.register(app, console, _known_errors)

from . import cli_ctf

cli_ctf.register(app, console, err, _known_errors, _store)

if __name__ == "__main__":  # pragma: no cover
    main()
