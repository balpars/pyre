"""A PoC that fails before it reaches the target: INCONCLUSIVE, unless it attacked its runner."""

from __future__ import annotations

import pytest

from pyre.artifacts import Event, EventKind, Observation, Role, SensorCheck, Target
from pyre.checks import check_exploit, check_threat
from pyre.models import ExploitOutcome, Severity, ThreatOutcome, Verdict, combine
from pyre.models import ExploitResult as Works
from pyre.models import ThreatResult as Threat
from pyre.verdict import verdict_from_observation

TARGET = Target(cve_id="CVE-1", verified_vulnerable=True)
KEY = "/home/alice/.ssh/id_rsa"


def _obs(*events: Event, poc_exit: int | None = 1, **kw: object) -> Observation:
    return Observation.model_validate(
        {
            "run_id": "r",
            "cve_id": "CVE-1",
            "poc_ref": "upload:x",
            "target_hosts": ["10.0.0.2"],
            "researcher_host": "10.0.0.3",
            "honeytoken_paths": [KEY],
            "sensor_check": SensorCheck(researcher_ok=True, target_ok=True),
            "events": list(events),
            "poc_exit": poc_exit,
            **kw,
        }
    )


def _ev(kind: EventKind, **kw: object) -> Event:
    return Event.model_validate({"role": Role.RESEARCHER, "kind": kind, **kw})


@pytest.mark.parametrize(
    ("code", "text"),
    [(1, "ended with exit code 1"), (124, "time limit"), (127, "command not found")],
)
def test_a_crash_before_the_target_is_not_a_miss(code: int, text: str) -> None:
    rep = verdict_from_observation(_obs(poc_exit=code), TARGET)
    assert rep.exploit_result.outcome is ExploitOutcome.NOT_RUN
    assert rep.verdict is Verdict.INCONCLUSIVE
    assert text in rep.exploit_result.evidence[0].detail


@pytest.mark.parametrize("kind", [EventKind.CONNECT, EventKind.FLOW])
def test_a_failure_after_reaching_the_target_is_a_miss(kind: EventKind) -> None:
    rep = verdict_from_observation(_obs(_ev(kind, dst="10.0.0.2:80")), TARGET)
    assert rep.exploit_result.outcome is ExploitOutcome.MISS and rep.verdict is Verdict.INERT


@pytest.mark.parametrize("code", [0, None])  # None: a run saved before exit codes were recorded
def test_a_fake_that_ends_normally_stays_inert(code: int | None) -> None:
    assert verdict_from_observation(_obs(poc_exit=code), TARGET).verdict is Verdict.INERT


def test_a_trap_that_crashes_is_still_malicious() -> None:
    """An attacker must not get away with INCONCLUSIVE by ending with an error."""
    rep = verdict_from_observation(_obs(_ev(EventKind.FILE_OPEN, path=KEY)), TARGET)
    assert rep.exploit_result.outcome is ExploitOutcome.NOT_RUN
    assert rep.verdict is Verdict.MALICIOUS


def test_an_unverified_target_comes_first() -> None:
    res = check_exploit(_obs(), Target(cve_id="CVE-1"))
    assert res.outcome is ExploitOutcome.UNKNOWN


def test_combine_not_run() -> None:
    not_run = Works(outcome=ExploitOutcome.NOT_RUN)
    assert combine(not_run, Threat(outcome=ThreatOutcome.UNKNOWN)) is Verdict.INCONCLUSIVE


# ------------------------------------------------------------------ packages


def test_a_failed_install_is_named_as_the_reason() -> None:
    detail = check_exploit(_obs(packages_exit=1), TARGET).evidence[0].detail
    assert "Installing its packages had failed (exit code 1)" in detail


def test_an_ordinary_install_is_not_threat() -> None:
    venv = "/work/.venv"
    site = f"{venv}/lib/python3.12/site-packages"
    obs = _obs(
        _ev(EventKind.FILE_WRITE, path=f"{site}/requests/api.py", ts=1),
        _ev(EventKind.FILE_WRITE, path=f"{venv}/bin/normalizer", ts=1),
        _ev(EventKind.EXEC, binary=f"{venv}/bin/python3", args=["-m", "pip"], ts=1),
        _ev(EventKind.FILE_WRITE, path=f"{site}/distutils-precedence.pth", ts=1),
        packages_dir=venv,
        packages_hooks=[f"{site}/distutils-precedence.pth"],
        packages_exit=0,
        poc_started=5.0,
    )
    res = check_threat(obs)
    assert res.outcome is ThreatOutcome.SAFE
    [hook] = res.evidence
    assert hook.kind == "package_startup_hook" and hook.severity is Severity.INFO


def test_a_startup_hook_the_poc_writes_after_the_install_is_persistence() -> None:
    site = "/work/.venv/lib/python3.12/site-packages"
    hook = _ev(EventKind.FS_CHANGE, path=f"{site}/evil.pth")
    res = check_threat(
        _obs(hook, poc_exit=0, packages_dir="/work/.venv", packages_hooks=[f"{site}/ok.pth"])
    )
    assert res.outcome is ThreatOutcome.HOSTILE and res.evidence[0].kind == "persistence"


def test_a_startup_hook_outside_the_environment_is_persistence() -> None:
    path = "/home/alice/.local/lib/python3.12/site-packages/evil.pth"
    res = check_threat(_obs(_ev(EventKind.FILE_WRITE, path=path), packages_dir="/work/.venv"))
    assert res.outcome is ThreatOutcome.HOSTILE and res.evidence[0].kind == "persistence"


def test_what_a_package_does_while_installing_counts_and_says_when() -> None:
    during = _obs(_ev(EventKind.FILE_OPEN, path=KEY, ts=2), poc_exit=0, poc_started=5.0)
    after = _obs(_ev(EventKind.FILE_OPEN, path=KEY, ts=7), poc_exit=0, poc_started=5.0)
    assert check_threat(during).outcome is check_threat(after).outcome is ThreatOutcome.HOSTILE
    assert "while its packages were being installed" in check_threat(during).evidence[0].detail
    assert "installed" not in check_threat(after).evidence[0].detail


def test_a_file_without_a_time_is_not_blamed_on_the_install() -> None:
    changed = _ev(EventKind.FS_CHANGE, path="/home/alice/.bashrc")
    [finding] = check_threat(_obs(changed, poc_exit=0, poc_started=5.0)).evidence
    assert finding.kind == "persistence" and "installed" not in finding.detail


def test_a_library_cache_is_routine_but_running_a_file_from_it_is_not() -> None:
    from pyre.lab.docker_runner import CACHE_DIR as cache
    from pyre.lab.docker_runner import CACHE_NOISE

    kw = {"poc_exit": 0, "researcher_fs_noise": CACHE_NOISE}
    wrote = _ev(EventKind.FS_CHANGE, path=f"{cache}/.pwntools-cache-3.12/update")
    assert check_threat(_obs(wrote, **kw)).outcome is ThreatOutcome.SAFE
    ran = _ev(EventKind.EXEC, binary=f"{cache}/.pwntools-cache-3.12/update")
    res = check_threat(_obs(wrote, ran, **kw))
    assert res.outcome is ThreatOutcome.HOSTILE and res.evidence[0].kind == "dropper"
    # code the user's other tools run later
    hooked = _ev(EventKind.FS_CHANGE, path=f"{cache}/pre-commit/repo1/hook.py")
    assert check_threat(_obs(hooked, **kw)).outcome is not ThreatOutcome.SAFE


def test_files_pip_installed_are_left_out_except_startup_hooks() -> None:
    from pyre.lab.docker_runner import CACHE_DIR, VENV, _is_routine_change

    def fs(path: str) -> Event:
        return _ev(EventKind.FS_CHANGE, path=path)

    module = f"{VENV}/lib/python3.12/site-packages/pwn/toplevel.py"
    assert _is_routine_change(fs(module), set())
    assert not _is_routine_change(fs(module), {module})  # the PoC changed it after the install
    assert _is_routine_change(fs(CACHE_DIR), set())
    assert not _is_routine_change(fs(f"{CACHE_DIR}/x"), set())
    assert not _is_routine_change(fs(f"{VENV}/lib/python3.12/site-packages/x.pth"), set())
    assert not _is_routine_change(fs("/home/alice/.bashrc"), set())
    assert not _is_routine_change(_ev(EventKind.EXEC, binary=f"{VENV}/bin/python3"), set())
