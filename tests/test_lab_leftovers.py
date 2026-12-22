"""What a run must not leave on the lab host: memory dumps and unnamed volumes."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from pyre.lab.network import LabNetwork, cleanup_labeled
from pyre.lab.shell import CommandResult


class FakeShell:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        out = {"ps": "c1\n", "logs": '{"kind":"ready"}', "run": "c1", "create": "c1"}
        return CommandResult(0, out.get(argv[1], ""), "")


def test_cleanup_removes_the_volumes_docker_made_for_the_container() -> None:
    sh = FakeShell()
    cleanup_labeled(sh, "pyre.run=r1")  # type: ignore[arg-type]
    assert ["docker", "rm", "-f", "-v", "c1"] in sh.calls


def test_no_container_can_write_a_memory_dump_to_the_host(tmp_path: Path) -> None:
    sh = FakeShell()
    with LabNetwork(
        sh,  # type: ignore[arg-type]
        "r1",
        subnet="10.89.0.0/24",
        workdir=tmp_path,
        labels={"pyre.run": "r1"},
        sleep=lambda _: None,
    ) as net:
        net.run("img", name="researcher", start=False)
    started = [c for c in sh.calls if c[:2] in (["docker", "run"], ["docker", "create"])]
    assert len(started) == 2
    assert all(c[c.index("--ulimit") + 1] == "core=1" for c in started)
    assert any(c[:4] == ["docker", "rm", "-f", "-v"] for c in sh.calls)
