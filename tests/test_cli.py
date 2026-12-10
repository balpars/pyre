"""CLI — JSON output, show/replay, readable errors, Threat+ warning."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pyre import cli
from pyre.cli import app

runner = CliRunner()


def _run_json(tmp_path: Path, cve: str) -> dict[str, Any]:
    res = runner.invoke(app, ["run", cve, "--mock", "--json", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 0, res.output
    data: dict[str, Any] = json.loads(res.stdout)
    return data


def test_run_mock_json_is_valid(tmp_path: Path) -> None:
    data = _run_json(tmp_path, "cve-2021-44228")
    assert data["verdict_report"]["verdict"] == "TROJANIZED"
    assert (tmp_path / data["run_id"] / "run.json").is_file()


def test_json_output_utf8(tmp_path: Path) -> None:
    """On Windows a redirected stdout becomes cp1254; characters like '→' must not crash."""
    env = {**os.environ, "PYTHONIOENCODING": "cp1254", "PYTHONUTF8": "0"}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pyre.cli",
            "run",
            "cve-2021-44228",
            "--mock",
            "--json",
            "--runs-dir",
            str(tmp_path),
        ],
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    data = json.loads(proc.stdout.decode("utf-8"))
    details = [e["detail"] for e in data["verdict_report"]["exploit_result"]["evidence"]]
    assert any("→" in d for d in details)


def test_show_and_replay_after_run(tmp_path: Path) -> None:
    run_id = _run_json(tmp_path, "cve-2014-3120")["run_id"]
    shown = runner.invoke(app, ["show", run_id, "--json", "--runs-dir", str(tmp_path)])
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.stdout)["verdict_report"]["verdict"] == "LEGIT"
    replayed = runner.invoke(app, ["replay", run_id, "--runs-dir", str(tmp_path)])
    assert replayed.exit_code == 0, replayed.output
    assert "LEGIT" in replayed.output and "replay" in replayed.output


def test_human_output_shows_claim_and_evidence(tmp_path: Path) -> None:
    res = runner.invoke(app, ["run", "cve-2099-00000", "--mock", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 0, res.output
    assert "INERT" in res.output
    assert "Target is VULNERABLE!" in res.output  # the claim is shown…
    assert "not used in the verdict" in res.output  # …but stays out of the judgment
    assert "no_target_effect" in res.output


def test_runs_lists_saved_ids(tmp_path: Path) -> None:
    run_id = _run_json(tmp_path, "cve-2023-99991")["run_id"]
    res = runner.invoke(app, ["runs", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 0 and run_id in res.output


def test_no_save_writes_nothing(tmp_path: Path) -> None:
    res = runner.invoke(
        app, ["run", "cve-2021-44228", "--mock", "--no-save", "--runs-dir", str(tmp_path)]
    )
    assert res.exit_code == 0, res.output
    assert not any(tmp_path.iterdir())


def test_unknown_fixture_exit_2(tmp_path: Path) -> None:
    res = runner.invoke(app, ["run", "cve-1999-0001", "--mock", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 2
    assert "fixture" in res.output.lower()
    assert "Traceback" not in res.output


def test_live_mode_exit_2(tmp_path: Path) -> None:
    res = runner.invoke(app, ["run", "cve-2021-44228", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 2
    assert "--null-poc" in res.output and "--mock" in res.output


def test_show_unknown_run_exit_2(tmp_path: Path) -> None:
    res = runner.invoke(app, ["show", "20990101T000000Z-cve-x-abcdef", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 2
    assert "not found" in res.output


def test_closed_pipe_exits_quietly(monkeypatch: pytest.MonkeyPatch) -> None:
    """`pyre runs | head -1`: Windows reports a closed pipe as EINVAL — not a traceback."""

    def closed_pipe() -> None:
        raise OSError(errno.EINVAL, "Invalid argument")

    monkeypatch.setattr(cli, "app", closed_pipe)
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 1


def test_other_oserror_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def disk_full() -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(cli, "app", disk_full)
    with pytest.raises(OSError, match="No space"):
        cli.main()


def test_inconclusive_with_hostile_warns(tmp_path: Path) -> None:
    res = runner.invoke(app, ["run", "cve-2020-00002", "--mock", "--runs-dir", str(tmp_path)])
    assert res.exit_code == 0, res.output
    assert "INCONCLUSIVE" in res.output
    assert "Threat+" in res.output and "DO NOT RUN" in res.output
