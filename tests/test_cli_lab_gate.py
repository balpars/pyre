"""CLI contract: commands that start containers refuse to run off the lab, PoC download stays
locked, and the JSON the web parses over ssh round-trips through the web's own models."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pyre.cli import app
from pyre.context import CveContext
from pyre.lab.shell import CommandResult
from pyre.target_builder import TargetPlan
from pyre.web.views import TARGET_ROWS

REC = Path(__file__).parent / "recordings" / "http"
runner = CliRunner()

LAB_COMMANDS = [
    ["run", "CVE-2021-41773", "--null-poc"],
    ["run", "CVE-2021-41773", "--sample", "legit"],
    ["sweep", "CVE-2021-41773"],
    ["setup-lab", "CVE-2021-41773", "--stdin"],
    ["clean-check", "20990101T000000Z-cve-2021-41773-abcdef"],
    ["target", "up", "CVE-2021-41773"],
    ["target", "down", "x"],
    ["target", "ls"],
    ["testbed", "check", "all"],
    ["testbed", "run", "all", "all"],
    ["pocs", "fetch", "CVE-2021-41773"],
    ["ctf", "ls"],
]


@pytest.fixture
def off_lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYRE_LAB_MARKER", str(tmp_path / "no-marker"))
    monkeypatch.setenv("PYRE_HTTP_RECORDINGS", str(REC))


@pytest.fixture
def on_lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "pyre-lab"
    marker.write_text("")
    monkeypatch.setenv("PYRE_LAB_MARKER", str(marker))
    monkeypatch.setenv("PYRE_HTTP_RECORDINGS", str(REC))
    monkeypatch.delenv("PYRE_ALLOW_POC_FETCH", raising=False)


@pytest.mark.parametrize("argv", LAB_COMMANDS, ids=lambda a: " ".join(a[:2]))
@pytest.mark.usefixtures("off_lab")
def test_lab_commands_refuse_off_the_lab(argv: list[str], tmp_path: Path) -> None:
    res = runner.invoke(app, [*argv], input="{}")
    assert res.exit_code == 2, res.output
    assert "not the lab" in res.output


@pytest.mark.usefixtures("on_lab")
def test_poc_download_stays_locked_on_the_lab() -> None:
    res = runner.invoke(app, ["pocs", "fetch", "CVE-2021-41773"])
    assert res.exit_code != 0
    assert "disabled" in res.output and "PYRE_ALLOW_POC_FETCH" in res.output


@pytest.mark.usefixtures("off_lab")
def test_context_json_parses_as_cve_context() -> None:
    res = runner.invoke(app, ["context", "CVE-2021-41773", "--json"])
    assert res.exit_code == 0, res.output
    ctx = CveContext.model_validate_json(res.stdout)
    assert ctx.cve_id == "CVE-2021-41773" and "path_traversal" in ctx.vuln_classes


@pytest.mark.usefixtures("off_lab")
def test_target_plan_json_parses_as_target_plan() -> None:
    res = runner.invoke(app, ["target", "plan", "CVE-2021-41773", "--json"])
    assert res.exit_code == 0, res.output
    tp = TargetPlan.model_validate_json(res.stdout)
    assert tp.status == "ready" and tp.variants["vulnerable"].endswith("2.4.49")


class _PsShell:
    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        return CommandResult(0, "abc\tt1-x\tCVE-2021-41773\tvulnerable\tUp 2 minutes\n", "")


@pytest.mark.usefixtures("on_lab")
def test_target_ls_json_is_what_the_web_parses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pyre.lab.shell.LocalShell", _PsShell)
    res = runner.invoke(app, ["target", "ls", "--json"])
    assert res.exit_code == 0, res.output
    [row] = TARGET_ROWS.validate_json(res.stdout)
    assert (row.run_id, row.cve_id, row.variant) == ("t1-x", "CVE-2021-41773", "vulnerable")


@pytest.mark.usefixtures("off_lab")
def test_testbed_ls_json() -> None:
    res = runner.invoke(app, ["testbed", "ls", "--json"])
    assert res.exit_code == 0, res.output
    ids = {a["id"] for a in json.loads(res.stdout)}
    assert {"tb-flask-debian", "tb-go-scratch"} <= ids
