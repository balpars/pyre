"""`pyre ctf …` — the CTF lab's plumbing in the lab VM (the web calls these over ssh)."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Annotated, cast

import typer
from rich.console import Console
from rich.markup import escape

from .errors import PyreError

AsJson = Annotated[bool, typer.Option("--json", help="JSON on stdout, progress on stderr")]
RunsDir = Annotated[Path | None, typer.Option("--runs-dir", help="Run store")]


def register(
    app: typer.Typer, console: Console, err: Console, known_errors: object, store_of: object
) -> None:
    guard = cast(Callable[[], AbstractContextManager[None]], known_errors)
    store_for = cast(Callable[[Path | None], object], store_of)
    ctf_app = typer.Typer(no_args_is_help=True, help="CTF lab: challenges from working PoCs")
    app.add_typer(ctf_app, name="ctf")

    def say_for(as_json: bool) -> Callable[[str], None]:
        out = err if as_json else console
        return lambda line: out.print(escape(line))

    def plan_for(cve_id: str):  # type: ignore[no-untyped-def]
        from . import target_builder
        from .net import make_fetcher

        tp = target_builder.plan(cve_id, make_fetcher())
        if tp.status != "ready":
            raise PyreError(f"target plan not ready: {'; '.join(tp.problems)}")
        return tp

    @ctf_app.command("build")
    def build_cmd(
        run_id: Annotated[str, typer.Argument(help="a lab run whose Works is a hit")],
        flag_path: Annotated[
            str | None, typer.Option("--flag-path", help="where the flag goes (default /flag.txt)")
        ] = None,
        as_json: AsJson = False,
        runs_dir: RunsDir = None,
    ) -> None:
        """Build a CTF challenge from a working run and prove its solve in the lab.

        Builds the clean check first if the run has none: the solve is that check's request,
        never the PoC's code.
        """
        from .cli_infra import require_lab
        from .lab import clean_run, ctf_run
        from .lab.shell import LocalShell
        from .runstore import RunStore

        require_lab(console)
        say = say_for(as_json)
        store = cast(RunStore, store_for(runs_dir))
        with guard():
            record = store.load_record(run_id)
            tp = plan_for(record.cve_id)
            check_file = store.run_dir(run_id) / clean_run.CLEAN_DIR / "check.json"
            if not check_file.is_file():
                say("No clean check yet: building it first (replays on fresh targets)…")
                replay = clean_run.make_replay(LocalShell(), tp, store.root)
                check = clean_run.build(run_id, store, tp, replay, progress=say)
                clean_run.save(check, store.run_dir(run_id))
            ch, pkg = ctf_run.build(
                run_id, store, tp, LocalShell(), flag_path=flag_path, progress=say
            )
        if as_json:
            sys.stdout.write(ch.model_dump_json(indent=2) + "\n")
            return
        state = "[green]validated[/]" if ch.validated else "[red]NOT validated[/]"
        console.print(f"challenge {ch.id}: {state}  {pkg}")

    @ctf_app.command("up")
    def up_cmd(
        challenge_id: Annotated[str, typer.Argument(help="challenge id")],
        port: Annotated[int, typer.Option("--port", help="port on 127.0.0.1")] = 18080,
        as_json: AsJson = False,
        runs_dir: RunsDir = None,
    ) -> None:
        """Start a challenge machine for players (published on the lab's 127.0.0.1 only)."""
        from .cli_infra import require_lab
        from .lab import ctf_run
        from .lab.shell import LocalShell
        from .runstore import RunStore

        require_lab(console)
        store = cast(RunStore, store_for(runs_dir))
        with guard():
            ch = ctf_run.load(ctf_run.find(store, challenge_id))
            machine = ctf_run.up(LocalShell(), store, plan_for(ch.cve_id), ch.id, port)
        if as_json:
            sys.stdout.write(machine.model_dump_json() + "\n")
            return
        console.print(f"[green]up[/] {ch.id} on 127.0.0.1:{machine.port}")

    @ctf_app.command("down")
    def down_cmd(
        challenge_id: Annotated[str, typer.Argument(help="challenge id")],
        runs_dir: RunsDir = None,
    ) -> None:
        """Stop a challenge machine and remove it."""
        from .cli_infra import require_lab
        from .lab import ctf_run
        from .lab.shell import LocalShell
        from .runstore import RunStore

        require_lab(console)
        store = cast(RunStore, store_for(runs_dir))
        with guard():
            ctf_run.down(LocalShell(), store, challenge_id)
        console.print(f"down {challenge_id}")

    @ctf_app.command("ls")
    def ls_cmd(as_json: AsJson = False) -> None:
        """Challenge machines that are up."""
        from .cli_infra import require_lab
        from .lab import ctf_run
        from .lab.shell import LocalShell

        require_lab(console)
        rows = ctf_run.machines(LocalShell())
        if as_json:
            sys.stdout.write(json.dumps([m.model_dump() for m in rows]) + "\n")
            return
        for m in rows:
            console.print(f"{m.id}  127.0.0.1:{m.port}  {m.status}")
