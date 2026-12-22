"""Pure parts of the lab target lifecycle — with a fake shell, without Docker."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml

from pyre import net, target_builder
from pyre.lab import target as lab_target
from pyre.lab.network import LabError
from pyre.lab.shell import CommandResult

REC = Path(__file__).parent / "recordings" / "http"


class FakeShell:
    def __init__(self, responses: dict[str, str]) -> None:
        self.responses = responses
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        key = " ".join(argv[:3])
        return CommandResult(0, self.responses.get(key, ""), "")


def test_subnet_allocation_skips_used_ranges() -> None:
    sh = FakeShell(
        {
            "docker network ls": "n1 n2",
            "docker network inspect": "10.89.0.0/24 172.17.0.0/16 10.89.1.0/24",
        }
    )
    assert lab_target.allocate_subnet(sh) == "10.89.2.0/24"  # type: ignore[arg-type]


def test_stage_compose_adds_resolv_and_disables_ipv6(tmp_path: Path) -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    staged = lab_target.stage_compose(
        tp,
        "vulnerable",
        network="pyre-x",
        run_id="r1",
        workdir=tmp_path,
        resolv=tmp_path / "resolv.conf",
    )
    path = staged.path
    compose = yaml.safe_load(path.read_text())
    svc = compose["services"][staged.service]
    assert f"{tmp_path / 'resolv.conf'}:/etc/resolv.conf:ro" in svc["volumes"]
    assert svc["sysctls"] == {"net.ipv6.conf.all.disable_ipv6": "1"}
    assert svc["ulimits"] == {"core": 1}  # a crash leaves no memory dump on the lab host
    assert (path.parent / "Dockerfile").read_text().startswith("FROM vulhub/httpd:2.4.49")


def test_canaries_unique_per_spot_and_staged_readable(tmp_path: Path) -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    sh = FakeShell({})
    a = lab_target.plant_canaries(sh, "cid", tp, tmp_path / "s1")  # type: ignore[arg-type]
    b = lab_target.plant_canaries(sh, "cid", tp, tmp_path / "s2")  # type: ignore[arg-type]
    assert a[0].token != b[0].token and a[0].token.startswith("PYRE-CANARY-")
    staged = tmp_path / "s1" / "target" / "pyre-canary" / "canary.txt"
    assert staged.read_text().strip() == a[0].token
    assert oct(staged.stat().st_mode)[-3:] == "644"
    assert sh.calls[0][:2] == ["docker", "cp"] and a[0].container_id == "cid"


def test_a_file_canary_holds_its_content_with_the_token(tmp_path: Path) -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    tp.entry.canaries = [
        target_builder.Canary(
            name="fs_root", path="/pyre-canary/canary.txt", content="pyre=%{canary}"
        )
    ]
    [c] = lab_target.plant_canaries(FakeShell({}), "cid", tp, tmp_path)  # type: ignore[arg-type]
    staged = tmp_path / "target" / "pyre-canary" / "canary.txt"
    assert staged.read_text() == f"pyre=%{c.token}"


def test_a_canary_can_go_into_a_helper_service(tmp_path: Path) -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    spots = [*tp.entry.canaries, target_builder.Canary(name="db", path="/x/c.txt", service="php")]
    tp.entry.canaries = spots
    sh = FakeShell({})
    planted = lab_target.plant_canaries(sh, "cid", tp, tmp_path / "s", {"php": "pid"})  # type: ignore[arg-type]
    assert [(c.service, c.container_id) for c in planted] == [(None, "cid"), ("php", "pid")]
    assert sorted(c[-1] for c in sh.calls) == ["cid:/", "pid:/"]
    with pytest.raises(LabError, match="'php' is not running"):
        lab_target.plant_canaries(sh, "cid", tp, tmp_path / "s")  # type: ignore[arg-type]


def test_list_targets_parses_only_target_rows() -> None:
    sh = FakeShell(
        {"docker ps --filter": "abc\tt1-x\tCVE-1\tvulnerable\tUp 2 minutes\nzzz\tt1-x\tCVE-1\t\tUp"}
    )
    rows = lab_target.list_targets(sh)  # type: ignore[arg-type]
    assert rows == [
        {
            "id": "abc",
            "run_id": "t1-x",
            "cve_id": "CVE-1",
            "variant": "vulnerable",
            "status": "Up 2 minutes",
        }
    ]


@pytest.mark.parametrize("bad", ["../etc", "x; rm -rf /", "A-UPPER", ""])
def test_down_rejects_bad_ids(bad: str, tmp_path: Path) -> None:
    with pytest.raises(LabError):
        lab_target.down(FakeShell({}), bad, work_root=tmp_path)  # type: ignore[arg-type]


class ScriptedShell:
    """Answers each call with the next scripted result."""

    def __init__(self, *results: CommandResult) -> None:
        self.results = list(results)
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        return self.results.pop(0)


RACE = CommandResult(1, "", "Error response from daemon: NotFound: parent snapshot sha256:27")


def test_compose_up_retries_the_snapshot_race_once() -> None:
    sh = ScriptedShell(RACE, CommandResult(0, "", ""))
    res = lab_target.compose_up(sh, ["docker", "compose"], sleep=lambda _s: None)  # type: ignore[arg-type]
    assert res.ok and len(sh.calls) == 2


@pytest.mark.parametrize(
    "first", [CommandResult(1, "", "build failed: no such file"), CommandResult(0, "", "")]
)
def test_compose_up_does_not_retry_anything_else(first: CommandResult) -> None:
    sh = ScriptedShell(first, CommandResult(0, "", ""))
    lab_target.compose_up(sh, ["docker", "compose"], sleep=lambda _s: None)  # type: ignore[arg-type]
    assert len(sh.calls) == 1


class _DbShell:
    """A database container that refuses `fails` times (still starting), then stores rows."""

    def __init__(self, fails: int = 0) -> None:
        self.fails = fails
        self.rows: list[str] = []
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        stmt = argv[-1]
        if self.fails:
            self.fails -= 1
            return CommandResult(1, "", "could not connect to server")
        if "INSERT" in stmt:
            self.rows.append(stmt.split("'")[3])
            return CommandResult(0, "", "")
        return CommandResult(0, "\n".join(self.rows), "")


def _sql_plan(**spot: object) -> target_builder.TargetPlan:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    base: dict[str, object] = {
        "name": "db",
        "kind": "sql",
        "service": "db",
        "engine": "postgres",
        "database": "shop",
    }
    tp.entry.canaries = [target_builder.Canary.model_validate({**base, **spot})]
    return tp


def test_sql_canary_planted_as_a_row_and_read_back(tmp_path: Path) -> None:
    sh = _DbShell(fails=2)  # the database is still starting
    waits: list[float] = []
    (c,) = lab_target.plant_canaries(
        sh,  # type: ignore[arg-type]
        "cid",
        _sql_plan(),
        tmp_path / "s",
        {"db": "dbid"},
        sleep=waits.append,
    )
    assert sh.rows == [c.token] and waits == [3.0, 3.0]
    assert (c.kind, c.container_id, c.path) == ("sql", "dbid", "postgres:db/shop#db")
    plant = sh.calls[0]
    assert plant[:4] == ["docker", "exec", "dbid", "sh"] and plant[-2] == "shop"
    assert "psql" in plant[5] and c.token in plant[-1]  # the token is an argument, not script
    assert "pyre_canary" in c.check[-1] and c.token not in c.check[-1]


def test_sql_canary_that_never_lands_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(LabError, match="planting failed: could not connect"):
        lab_target.plant_canaries(
            _DbShell(fails=99),  # type: ignore[arg-type]
            "cid",
            _sql_plan(),
            tmp_path / "s",
            {"db": "dbid"},
            sleep=lambda _s: None,
            wait_s=6.0,
        )


def test_mysql_and_command_canaries() -> None:
    my = target_builder.Canary(name="u", kind="sql", engine="mysql", database="app")
    plant, check = lab_target.canary_commands(my, "TOK")
    assert "MYSQL_ROOT_PASSWORD" in plant[2] and plant[-2:] == ["app", plant[-1]]
    assert "'TOK'" in plant[-1] and "WHERE name = 'u'" in check[-1]
    cmd = target_builder.Canary(
        name="note", kind="command", command=["app", "note", "{canary}"], check=["app", "notes"]
    )
    assert lab_target.canary_commands(cmd, "TOK") == (["app", "note", "TOK"], ["app", "notes"])
    assert cmd.location == "target#note"


@pytest.mark.parametrize(
    "spot",
    [
        {"name": "f", "path": "relative.txt"},
        {"name": "s", "kind": "sql", "engine": "mysql"},  # no database
        {"name": "s", "kind": "sql", "engine": "mysql", "database": "a; drop"},
        {"name": "s", "kind": "sql", "engine": "mysql", "database": "a", "statement": "SELECT 1"},
        {"name": "c", "kind": "command", "command": ["true"]},
        {"name": "bad name", "path": "/x"},
        {"name": "f", "path": "/x", "content": "no token here"},
    ],
)
def test_incomplete_canaries_are_rejected(spot: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        target_builder.Canary.model_validate(spot)
