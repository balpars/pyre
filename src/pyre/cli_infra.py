"""Infrastructure commands: `pyre context`, `pyre target ...`, `pyre testbed ...`, `pyre pocs ...`.

`cli.py` wires this module in with `register(app)`. Every command supports `--json`;
the web UI reads this JSON (same models, no separate business logic).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import BaseModel
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import context, net

Refresh = Annotated[
    bool, typer.Option("--refresh", help="Skip the cache, fetch again from the sources")
]
AsJson = Annotated[bool, typer.Option("--json", help="Write only JSON")]
VariantOpt = Annotated[str, typer.Option("--variant", help="vulnerable | patched | mitigated")]


make_fetcher = net.make_fetcher  # for old imports


def print_json(console: Console, model: BaseModel) -> None:
    """Raw JSON (no rich formatting): the web and scripts read this."""
    sys.stdout.write(model.model_dump_json() + "\n")
    sys.stdout.flush()


def register(app: typer.Typer, console: Console, known_errors: object) -> None:
    from collections.abc import Callable
    from contextlib import AbstractContextManager
    from typing import cast

    guard = cast(Callable[[], AbstractContextManager[None]], known_errors)

    @app.command("context")
    def context_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
        as_json: AsJson = False,
        refresh: Refresh = False,
    ) -> None:
        """Gather CVE info: affected versions, fixes, related CVEs (OSV + NVD)."""
        with guard():
            ctx = context.gather(cve_id, make_fetcher(refresh=refresh))
        if as_json:
            print_json(console, ctx)
        else:
            render_context(console, ctx)

    target_app = typer.Typer(
        no_args_is_help=True, help="Target plan and the target environment in the lab"
    )
    app.add_typer(target_app, name="target")

    @target_app.command("plan")
    def target_plan_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
        as_json: AsJson = False,
        refresh: Refresh = False,
        show_compose: Annotated[
            bool, typer.Option("--compose", help="Also show each variant's lab compose")
        ] = False,
    ) -> None:
        """Target plan from CVE info: vulnerable/patched/mitigation images and their reasons.

        Does not touch the lab.
        """
        from . import target_builder

        with guard():
            tp = target_builder.plan(cve_id, make_fetcher(refresh=refresh))
        if as_json:
            print_json(console, tp)
            return
        render_plan(console, tp)
        if show_compose and tp.status == "ready":
            import yaml

            for variant in tp.variants:
                with guard():
                    r = target_builder.render_compose(
                        tp,
                        variant,  # type: ignore[arg-type]
                        network="pyre-<run>",
                        run_id="<run>",
                        subnet="10.89.0.0/24",  # the run's own /24 in the lab
                    )
                console.rule(f"{variant} compose")
                console.print(escape(yaml.safe_dump(r.compose, sort_keys=False)))
                for note in r.notes:
                    console.print(f"[dim]• {escape(note)}[/]")

    @target_app.command("up")
    def target_up_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
        variant: VariantOpt = "vulnerable",
        keep: Annotated[
            bool, typer.Option("--keep/--check", help="Leave running / bring up-check-tear down")
        ] = True,
        as_json: AsJson = False,
    ) -> None:
        """Bring the target up in the lab, wait until ready, plant canaries (lab VM only, root).

        Only the catalog's harmless readiness request goes to the target; no exploit is sent.
        """
        from . import target_builder
        from .lab import target as lab_target
        from .lab.compose import Variant
        from .lab.shell import LocalShell

        require_lab(console)
        if variant not in ("vulnerable", "patched", "mitigated"):
            raise typer.BadParameter("variant: vulnerable | patched | mitigated")
        with guard():
            tp = target_builder.plan(cve_id, make_fetcher())
            run_id = lab_target.new_target_run_id(tp.cve_id, variant)
            if not as_json:
                console.print(f"[dim]{run_id}: bringing up {tp.variants.get(variant, '?')}…[/]")
            handle = lab_target.up(
                LocalShell(),
                tp,
                cast(Variant, variant),
                run_id=run_id,
                keep=keep,
            )
        if as_json:
            print_json(console, handle)
            return
        console.print(
            f"[green]ready[/] {handle.run_id}  {handle.image}  {handle.ip}:{handle.port}  "
            f"({handle.ready_after_s} s)  {'running' if keep else 'checked and torn down'}"
        )
        for c in handle.canaries:
            console.print(f"  canary {c.name}: {c.path}")
        for n in handle.notes:
            console.print(f"[dim]  • {escape(n)}[/]")

    @target_app.command("down")
    def target_down_cmd(
        run_id: Annotated[str, typer.Argument(help="id listed by `pyre target ls`")],
    ) -> None:
        """Tear down a persistent target (by label: containers, network, working directory)."""
        from .lab import target as lab_target
        from .lab.shell import LocalShell

        require_lab(console)
        with guard():
            removed = lab_target.down(LocalShell(), run_id)
        console.print("torn down" if removed else "was already gone")

    @target_app.command("ls")
    def target_ls_cmd(as_json: AsJson = False) -> None:
        """Persistent targets that are running."""
        import json

        from .lab import target as lab_target
        from .lab.shell import LocalShell

        require_lab(console)
        rows = lab_target.list_targets(LocalShell())
        if as_json:
            sys.stdout.write(json.dumps(rows) + "\n")
            return
        for r in rows:
            console.print(f"{r['run_id']}  {r['cve_id']}  {r['variant']}  [dim]{r['status']}[/]")
        if not rows:
            console.print("[dim]no running targets[/]")

    testbed_app = typer.Typer(
        no_args_is_help=True, help="Testbed apps: our own targets for testing the lab itself"
    )
    app.add_typer(testbed_app, name="testbed")

    @testbed_app.command("ls")
    def testbed_ls_cmd(as_json: AsJson = False) -> None:
        """Testbed apps found in lab/testbed/apps."""
        import json

        from . import testbed

        with guard():
            apps = testbed.load_apps()
        if as_json:
            sys.stdout.write(json.dumps([a.model_dump(mode="json") for a in apps]) + "\n")
            return
        for a in apps:
            console.print(
                f"{a.id}  [dim]{a.base} · {', '.join(a.stack)} · {', '.join(a.package_managers)}[/]"
            )

    @testbed_app.command("check")
    def testbed_check_cmd(
        app_id: Annotated[str, typer.Argument(help="a testbed app id, or 'all'")],
        variant: Annotated[
            str, typer.Option("--variant", help="vulnerable | patched | all")
        ] = "vulnerable",
        as_json: AsJson = False,
    ) -> None:
        """Level A: bring the app up, read canaries back, smoke requests, tear down (lab VM, root).

        Exit code 1 if any check fails.
        """
        import json

        from . import testbed
        from .lab import target as lab_target
        from .lab import testbed_check
        from .lab.compose import Variant
        from .lab.shell import LocalShell

        require_lab(console)
        if variant not in ("vulnerable", "patched", "all"):
            raise typer.BadParameter("variant: vulnerable | patched | all")
        with guard():
            apps = testbed.load_apps() if app_id == "all" else [testbed.get_app(app_id)]
        reports = []
        for a in apps:
            for v in a.variants if variant == "all" else [variant]:
                if v not in a.variants:
                    continue
                run_id = lab_target.new_target_run_id(a.id, v)
                if not as_json:
                    console.print(f"[dim]{run_id}: {a.id} ({v})…[/]")
                rep = testbed_check.check(LocalShell(), a, cast(Variant, v), run_id=run_id)
                reports.append(rep)
                if as_json:  # progress for the web job; the result is the JSON on stdout
                    _progress(f"{'ok' if rep.ok else 'failed'}: {a.id} ({v})")
                else:
                    render_bring_up(console, rep)
        if as_json:
            sys.stdout.write(json.dumps([r.model_dump(mode="json") for r in reports]) + "\n")
        if not all(r.ok for r in reports):
            raise typer.Exit(code=1)

    @testbed_app.command("run")
    def testbed_run_cmd(
        app_id: Annotated[str, typer.Argument(help="a testbed app id, or 'all'")],
        scenario_id: Annotated[str, typer.Argument(help="a scenario id, or 'all'")],
        variant: Annotated[
            str, typer.Option("--variant", help="vulnerable | patched | all")
        ] = "vulnerable",
        runs_dir: Annotated[
            Path | None, typer.Option("--runs-dir", help="Run store (default: ./runs)")
        ] = None,
        as_json: AsJson = False,
    ) -> None:
        """Level B: verify, detonate the scenario, judge, compare with its expectation (lab VM, root).

        Every run is saved in the run store. Exit code 1 if any run does not match.
        """
        import json

        from . import testbed
        from .lab import testbed_run
        from .lab.compose import Variant
        from .lab.shell import LocalShell
        from .runstore import RunStore

        require_lab(console)
        if variant not in ("vulnerable", "patched", "all"):
            raise typer.BadParameter("variant: vulnerable | patched | all")
        with guard():
            apps = testbed.load_apps() if app_id == "all" else [testbed.get_app(app_id)]
            scenarios = (
                testbed.load_scenarios()
                if scenario_id == "all"
                else [testbed.get_scenario(scenario_id)]
            )
        store = RunStore(runs_dir) if runs_dir else RunStore.default()
        reports = []
        for a in apps:
            for sc in scenarios:
                for v in a.variants if variant == "all" else [variant]:
                    if v not in a.variants:
                        continue
                    why = testbed.skip_reason(sc, a.id, v)
                    if why is not None:
                        if not as_json:
                            console.print(f"[dim]skip {a.id} × {sc.id} ({v}): {why}[/]")
                        continue
                    if not as_json:
                        console.print(f"[dim]{a.id} × {sc.id} ({v})…[/]")
                    rep = testbed_run.run_scenario(
                        LocalShell(), a, sc, cast(Variant, v), store=store
                    )
                    reports.append(rep)
                    if as_json:  # progress for the web job; the result is the JSON on stdout
                        verdict = rep.verdict or rep.error or "error"
                        status = "ok" if rep.ok else "mismatch"
                        _progress(f"{status}: {a.id} × {sc.id} ({v}) → {verdict}")
                    else:
                        render_scenario(console, rep)
        if as_json:
            sys.stdout.write(json.dumps([r.model_dump(mode="json") for r in reports]) + "\n")
        if not all(r.ok for r in reports):
            raise typer.Exit(code=1)

    @app.command("web")
    def web_cmd(
        port: Annotated[int, typer.Option("--port", min=1024, max=65535)] = 8765,
        runs_dir: Annotated[
            Path | None, typer.Option("--runs-dir", help="Run store (default: ./runs)")
        ] = None,
    ) -> None:
        """Web management UI (127.0.0.1 only; needs the web extra)."""
        try:
            from .web.app import serve
        except ImportError as exc:
            console.print(
                "[bold red]error:[/] "
                + escape(f"web dependencies missing: pip install -e '.[web]' ({exc})")
            )
            raise typer.Exit(code=2) from exc
        console.print(f"PYRE web: http://127.0.0.1:{port}/")
        serve(port=port, runs_dir=runs_dir)

    pocs_app = typer.Typer(
        no_args_is_help=True, help="PoC candidates: search, selection, quarantine"
    )
    app.add_typer(pocs_app, name="pocs")

    @pocs_app.command("search")
    def pocs_search_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
        as_json: AsJson = False,
        refresh: Refresh = False,
        limit: Annotated[int, typer.Option("--limit", help="Number of candidates to show")] = 30,
    ) -> None:
        """Search GitHub, Exploit-DB and (with $VULNERS_API_KEY) Vulners for PoC candidates.

        Metadata only: no code is downloaded."""
        from . import poc_search, vulners

        with guard():
            res = poc_search.search(
                cve_id, make_fetcher(refresh=refresh), vulners_key=vulners.load_key()
            )
        if as_json:
            print_json(console, res)
            return
        tbl = Table(title=f"{res.cve_id}: {len(res.candidates)} candidates", title_justify="left")
        for col in ("#", "id", "language", "★", "updated", "description"):
            tbl.add_column(col)
        for i, c in enumerate(res.candidates[:limit], 1):
            tbl.add_row(
                str(i),
                c.id,
                c.language or "-",
                str(c.stars or "-"),
                (c.updated_at or "")[:10],
                escape(c.description[:60]),
            )
        console.print(tbl)
        console.print(f"[dim]sources: {res.sources}  (stars are not used in the verdict)[/]")

    @pocs_app.command("select")
    def pocs_select_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
        ids: Annotated[
            str | None,
            typer.Option("--ids", help="Comma-separated ids or row numbers (e.g. 1,3,edb:50383)"),
        ] = None,
        auto: Annotated[
            bool, typer.Option("--auto", help="Autonomous mode: those matching the filters")
        ] = False,
        max_count: Annotated[int, typer.Option("--max")] = 10,
        min_stars: Annotated[int, typer.Option("--min-stars")] = 0,
        lang: Annotated[list[str] | None, typer.Option("--lang", help="Repeatable")] = None,
        as_json: AsJson = False,
    ) -> None:
        """Select the PoCs to test: manually (--ids) or autonomously (--auto)."""
        from . import poc_search, vulners

        if auto == (ids is not None):
            raise typer.BadParameter("exactly one of: --ids or --auto")
        with guard():
            res = poc_search.search(cve_id, make_fetcher(), vulners_key=vulners.load_key())
            if auto:
                chosen = poc_search.auto_select(
                    res, max_count=max_count, min_stars=min_stars, languages=lang
                )
                filters: dict[str, str | int] = {
                    "max": max_count,
                    "min_stars": min_stars,
                    "lang": ",".join(lang or []),
                }
            else:
                chosen, filters = _resolve_ids(res, ids or ""), {}
            sel = poc_search.Selection(
                cve_id=res.cve_id, mode="auto" if auto else "manual", ids=chosen, filters=filters
            )
            path = poc_search.save_selection(sel)
        if as_json:
            print_json(console, sel)
            return
        console.print(f"{len(chosen)} PoC(s) selected → {path}")
        for i in chosen:
            console.print(f"  • {i}")

    @pocs_app.command("fetch")
    def pocs_fetch_cmd(
        cve_id: Annotated[str, typer.Argument(help="e.g. CVE-2021-41773")],
    ) -> None:
        """Download selected PoCs to quarantine in the lab VM (disabled by default)."""
        from .lab import quarantine

        require_lab(console)
        with guard():
            quarantine.require_fetch_allowed()
            raise quarantine.QuarantineError(
                "the quarantine download flow is not wired up yet. "
                "Run a PoC you have with `pyre run --poc <dir>` instead"
            )


def _resolve_ids(res: object, spec: str) -> list[str]:
    """'1,3,edb:50383' → candidate ids. An unknown id is an InputError."""
    from .errors import InputError
    from .poc_search import SearchResult

    assert isinstance(res, SearchResult)
    by_id = {c.id: c for c in res.candidates}
    out: list[str] = []
    for part in (p.strip() for p in spec.split(",") if p.strip()):
        if part.isdigit():
            idx = int(part) - 1
            if not 0 <= idx < len(res.candidates):
                raise InputError(f"row number out of range: {part}")
            out.append(res.candidates[idx].id)
        elif part in by_id:
            out.append(part)
        else:
            raise InputError(f"unknown candidate: {part}")
    return list(dict.fromkeys(out))


def require_lab(console: Console) -> None:
    """Lab commands run only on a machine with the /etc/pyre-lab marker (exit code 2)."""
    from .lab.doctor import LAB_MARKER

    marker = Path(os.environ.get("PYRE_LAB_MARKER", str(LAB_MARKER)))
    if not marker.exists():
        console.print(f"[bold red]error:[/] this machine is not the lab (no {marker})")
        raise typer.Exit(code=2)


def _progress(line: str) -> None:
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


def render_bring_up(console: Console, rep: object) -> None:
    from .lab.testbed_check import BringUpReport

    assert isinstance(rep, BringUpReport)
    head = "[green]ok[/]" if rep.ok else "[bold red]failed[/]"
    facts = f"{rep.os}/{rep.arch}, {rep.size_mb} MB" if rep.arch else ""
    console.print(f"{head} {rep.app_id} ({rep.variant})  [dim]{facts}[/]")
    for s in rep.steps:
        mark = "[green]✓[/]" if s.ok else "[red]✗[/]"
        console.print(f"  {mark} {s.name:<9} {s.seconds:>6.1f} s  [dim]{escape(s.detail)}[/]")


def render_scenario(console: Console, rep: object) -> None:
    from .lab.testbed_run import ScenarioReport

    assert isinstance(rep, ScenarioReport)
    head = "[green]ok[/]" if rep.ok else "[bold red]mismatch[/]"
    console.print(
        f"{head} {rep.app_id} × {rep.scenario_id} ({rep.variant})  "
        f"{rep.verdict or '—'}  [dim]W {rep.works} · T {rep.threat} · "
        f"verified={rep.verified} · {rep.seconds} s · {rep.run_id}[/]"
    )
    if rep.evidence:
        console.print(f"  [dim]evidence: {', '.join(rep.evidence)}[/]")
    if rep.sub_decisions:
        console.print(f"  [dim]sub-decisions: {', '.join(rep.sub_decisions)}[/]")
    for p in rep.problems:
        console.print(f"  [red]✗[/] {escape(p)}")
    if rep.error:
        console.print(f"  [red]error:[/] {escape(rep.error)}")


def render_plan(console: Console, tp: object) -> None:
    from .target_builder import TargetPlan

    assert isinstance(tp, TargetPlan)
    style = "green" if tp.status == "ready" else "yellow"
    console.print(f"[bold]{tp.cve_id}[/]  plan: [{style}]{tp.status}[/]")
    ch = tp.choice
    if ch.product:
        console.print(
            f"Product: {ch.product} ({ch.product_kind})   Configuration: {tp.config_source}"
        )
    tbl = Table(show_lines=True)
    tbl.add_column("variant")
    tbl.add_column("image")
    tbl.add_column("reason")
    for kind in ("vulnerable", "patched", "mitigated"):
        img = getattr(ch, kind)
        if img is not None:
            tbl.add_row(kind, img.image, escape(img.reason))
    if tbl.row_count:
        console.print(tbl)
    for r in ch.rejected:
        console.print(f"[dim]rejected: {escape(r)}[/]")
    if tp.entry is not None:
        v = tp.entry.verifier.status
        console.print(
            f"Verifier: {'defined' if v == 'defined' else '[yellow]not defined[/] '}"
            f"{'' if v == 'defined' else '(target counts as unverified → INCONCLUSIVE)'}"
        )
    for p in tp.problems:
        console.print(f"[yellow]! {escape(p)}[/]")


def render_context(console: Console, ctx: context.CveContext) -> None:
    console.print(f"[bold]{ctx.cve_id}[/]  [dim]{ctx.published or ''}[/]")
    console.print(escape(ctx.summary))
    console.print(
        f"\n[bold]Class:[/] {', '.join(ctx.vuln_classes)}   [bold]CWE:[/] {', '.join(ctx.cwes) or '-'}"
    )

    tbl = Table(title="Affected versions", title_justify="left", show_lines=False)
    tbl.add_column("product")
    tbl.add_column("range")
    tbl.add_column("source", style="dim")
    for prod in ctx.products:
        for r in ctx.ranges_for(prod):
            tbl.add_row(prod, r.describe().removeprefix(prod).strip(), r.source)
    console.print(tbl)

    if ctx.fixed_versions:
        console.print("[bold]Fixed versions:[/]")
        for prod, vers in ctx.fixed_versions.items():
            console.print(f"  {prod}: {', '.join(vers)}")
    if ctx.related:
        console.print("[bold]Related CVEs:[/]")
        for rel in ctx.related:
            label = "incomplete fix" if rel.relation == "incomplete_fix_of" else "mentions"
            console.print(f"  {rel.cve_id} [dim]({label})[/] {escape(rel.summary[:110])}…")
    if ctx.mitigations:
        console.print("[bold]Configuration and mitigations:[/]")
        for m in ctx.mitigations:
            console.print(f"  • {escape(m)}")
    if ctx.conflicts:
        console.print("[bold yellow]Source conflicts:[/]")
        for c in ctx.conflicts:
            console.print(f"  ! {escape(c)}")
    src = ", ".join(f"{k}={v.status}" for k, v in ctx.sources.items())
    console.print(f"[dim]sources: {src}[/]")
