"""pyre doctor — error paths with a fake Shell, without Docker."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pyre.cli import app
from pyre.lab.doctor import ALL_CHECKS, CheckStatus, run_doctor
from pyre.lab.shell import Background, CommandResult

MARKER = Path("/etc/pyre-lab")


class _NoProc:
    def stop(self) -> None:
        pass


class FakeShell:
    def __init__(
        self,
        *,
        lab: bool = True,
        root: bool = True,
        handler: Callable[[list[str]], CommandResult] | None = None,
    ) -> None:
        self.lab = lab
        self.root = root
        self.handler = handler or (lambda argv: CommandResult(1, "", "missing"))
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        return self.handler(list(argv))

    def spawn(self, argv: Sequence[str]) -> Background:
        self.calls.append(list(argv))
        return _NoProc()

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        if path == MARKER:
            return "host=test\n" if self.lab else None
        return None

    def file_size(self, path: Path) -> int | None:
        return None

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        return None

    def list_dir(self, path: Path) -> list[Path]:
        return []

    def is_root(self) -> bool:
        return self.root

    def machine(self) -> str:
        return "x86_64"


def _doctor(shell: FakeShell):  # type: ignore[no-untyped-def]
    return run_doctor(shell, lab_marker=MARKER, sleep=lambda s: None, token=lambda: "t0k")


def test_not_a_lab_skips_everything_without_running_commands() -> None:
    shell = FakeShell(lab=False)
    report = _doctor(shell)
    assert report.lab is False and report.ok is False
    assert [c.name for c in report.checks] == list(ALL_CHECKS)
    assert {c.status for c in report.checks} == {CheckStatus.SKIP}
    assert "not a lab" in report.checks[0].detail
    assert shell.calls == []


def test_not_root_fails_root_and_skips_rest() -> None:
    report = _doctor(FakeShell(root=False))
    by = {c.name: c for c in report.checks}
    assert by["lab_marker"].status is CheckStatus.OK
    assert by["root"].status is CheckStatus.FAIL
    assert all(c.status is CheckStatus.SKIP for c in report.checks[2:])
    assert report.ok is False


def test_broken_docker_reports_every_check_and_cleans_up() -> None:
    shell = FakeShell()
    report = _doctor(shell)
    assert [c.name for c in report.checks] == list(ALL_CHECKS)
    by = {c.name: c for c in report.checks}
    assert by["docker_rootful"].status is CheckStatus.FAIL
    assert by["rosetta_argv"].status is CheckStatus.SKIP
    assert by["sensor_busybox_static"].status is CheckStatus.FAIL
    assert by["boundary_attempts"].status is CheckStatus.FAIL
    assert by["gateway_egress"].status is CheckStatus.FAIL
    assert "scenario error" in by["gateway_egress"].detail
    assert report.ok is False
    sweeps = [c for c in shell.calls if c[:3] == ["docker", "ps", "-aq"]]
    assert len(sweeps) >= 2  # leftover cleanup at the start and at the end


def test_exception_in_one_check_does_not_stop_the_others() -> None:
    def handler(argv: list[str]) -> CommandResult:
        if argv[:2] == ["docker", "info"]:
            raise RuntimeError("boom")
        if argv[:2] == ["iptables", "-V"]:
            return CommandResult(0, "iptables v1.8.10 (nf_tables)\n")
        return CommandResult(1, "", "missing")

    report = _doctor(FakeShell(handler=handler))
    by = {c.name: c for c in report.checks}
    assert by["docker_rootful"].status is CheckStatus.FAIL
    assert "exception: RuntimeError: boom" in by["docker_rootful"].detail
    assert by["iptables_backend"].status is CheckStatus.OK
    assert "nf_tables" in by["iptables_backend"].detail


def test_rootless_docker_is_a_failure() -> None:
    def handler(argv: list[str]) -> CommandResult:
        if argv[:2] == ["docker", "info"]:
            return CommandResult(0, '29.0.0 ["name=seccomp","name=rootless"]\n')
        return CommandResult(1, "", "missing")

    by = {c.name: c for c in _doctor(FakeShell(handler=handler)).checks}
    assert by["docker_rootful"].status is CheckStatus.FAIL
    assert "rootless" in by["docker_rootful"].detail


def test_cli_doctor_off_lab_exits_2_with_valid_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PYRE_LAB_MARKER", str(tmp_path / "missing"))
    res = CliRunner().invoke(app, ["doctor", "--json"])
    assert res.exit_code == 2
    data = json.loads(res.stdout)
    assert data["lab"] is False and data["ok"] is False
    assert len(data["checks"]) == len(ALL_CHECKS)


def test_cli_doctor_off_lab_human_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PYRE_LAB_MARKER", str(tmp_path / "missing"))
    res = CliRunner().invoke(app, ["doctor"])
    assert res.exit_code == 2
    assert "not a lab" in res.stdout


def _empty_root_shell(start_rc: int) -> FakeShell:
    def handler(argv: list[str]) -> CommandResult:
        if argv[0] == "sh" and "docker import" in argv[-1]:
            return CommandResult(0, "sha256:e", "")
        if argv[:2] == ["docker", "start"]:
            return CommandResult(start_rc, "", "exec /busybox: no such file or directory")
        if argv[0] == "docker" and argv[1] in ("create", "cp", "rm", "rmi"):
            return CommandResult(0, "cid", "")
        return CommandResult(1, "", "missing")

    return FakeShell(handler=handler)


def test_sensor_busybox_check_runs_the_probe_busybox_in_an_empty_root() -> None:
    shell = _empty_root_shell(0)
    by = {c.name: c for c in _doctor(shell).checks}
    assert by["sensor_busybox_static"].status is CheckStatus.OK
    assert ["docker", "start", "-a", "cid"] in shell.calls
    assert ["docker", "cp", "cid:/bin/busybox"] == next(
        c for c in shell.calls if c[:2] == ["docker", "cp"]
    )[:3]


def test_sensor_busybox_check_fails_when_the_busybox_needs_a_loader() -> None:
    by = {c.name: c for c in _doctor(_empty_root_shell(255)).checks}
    assert by["sensor_busybox_static"].status is CheckStatus.FAIL
    assert "no such file" in by["sensor_busybox_static"].detail


# ---------- Copy Fail guard (CVE-2026-31431) ----------


def _guard(showconfig: str = "", changelog: str = "", modules: str = ""):  # type: ignore[no-untyped-def]
    from pyre.lab import doctor

    def handler(argv: list[str]) -> CommandResult:
        if argv == ["uname", "-r"]:
            return CommandResult(0, "6.8.0-149-generic\n", "")
        if argv[:2] == ["modprobe", "--showconfig"]:
            return CommandResult(0, showconfig, "")
        if argv[0] == "sh":
            return CommandResult(0, changelog, "")
        return CommandResult(1, "", "")

    class Shell(FakeShell):
        def read_text(self, path: Path, offset: int = 0) -> str | None:
            return modules if path == Path("/proc/modules") else super().read_text(path, offset)

    ctx = doctor._Ctx(shell=Shell(handler=handler), sleep=lambda s: None,  # type: ignore[arg-type]
                      token=lambda: "t", workdir=Path("/tmp"))  # fmt: skip
    return doctor._copy_fail_guard(ctx)


def test_copy_fail_guard_passes_with_the_fix_or_the_module_blocked() -> None:
    fixed = "/usr/share/doc/linux-image-6.8.0-149-generic/changelog.Debian.gz\n"
    assert _guard(changelog=fixed)[0] is CheckStatus.OK
    status, detail = _guard(showconfig="alias x y\ninstall algif_aead /bin/false\n")
    assert status is CheckStatus.OK and "blocked by modprobe" in detail
    assert _guard(showconfig="blacklist algif_aead\n")[0] is CheckStatus.OK


def test_copy_fail_guard_fails_when_containers_could_reach_the_bug() -> None:
    status, detail = _guard()
    assert status is CheckStatus.FAIL and "bootstrap.sh" in detail
    # blocked now, but already loaded before the rule: still reachable
    loaded = "algif_aead 20480 0 - Live 0x0\n"
    assert (
        _guard(showconfig="install algif_aead /bin/false\n", modules=loaded)[0] is CheckStatus.FAIL
    )
    # another module's rule does not count
    assert _guard(showconfig="install algif_hash /bin/false\n")[0] is CheckStatus.FAIL
