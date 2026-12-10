"""Testbed scenarios: loading, expectations, the PoC gate in DockerRunner, the level B flow."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

import pytest
from factories import CANARY, TARGET_IP, ev, make_observation, verified_target

from pyre import testbed
from pyre.artifacts import DetonationResult, EventKind, PoC, Role, Target
from pyre.errors import NotReadyError
from pyre.events import ListSink
from pyre.lab import target as lab_target
from pyre.lab import testbed_run
from pyre.lab.docker_runner import DockerRunner, PocPayload
from pyre.lab.shell import CommandResult
from pyre.runstore import RunStore
from pyre.verdict import verdict_from_observation

FLASK = "tb-flask-debian"


# --------------------------------------------------------------------------- loading


def test_repo_scenarios_load_with_expectations() -> None:
    scenarios = testbed.load_scenarios()
    assert "legit-read" in {s.id for s in scenarios}
    for sc in scenarios:
        assert sc.expect, f"{sc.id}: needs at least one expectation"
        assert sc.ref == f"testbed:{sc.id}"
        assert sc.entrypoint in sc.files()
        assert "scenario.yaml" not in sc.files()


def test_argv_fills_placeholders() -> None:
    sc = testbed.get_scenario("legit-read")
    assert sc.argv({"{TARGET_URL}": "http://t:8080"}) == ["python3", "poc.py", "http://t:8080"]
    assert sc.argv({}) == ["python3", "poc.py", "{TARGET_URL}"]


# --------------------------------------------------------------------------- compare


def _report(*events: Any, **ctx: Any) -> Any:
    return verdict_from_observation(make_observation(events=list(events), **ctx), verified_target())


LEAK = ev(Role.RESEARCHER, EventKind.FLOW, dst=f"{TARGET_IP}:80", data=f"200 OK {CANARY}")


def test_compare_matches_a_legit_run() -> None:
    expect = testbed.Expectation.model_validate(
        {
            "verdict": "LEGIT",
            "works": "hit",
            "threat": "safe",
            "impact": "info-leak",
            "evidence": ["canary_read"],
            "absent": ["exfil"],
        }
    )
    assert testbed.compare(expect, _report(LEAK)) == []


def test_compare_lists_every_difference() -> None:
    expect = testbed.Expectation.model_validate(
        {
            "verdict": "LEGIT",
            "works": "hit",
            "threat": "safe",
            "evidence": ["command_exec"],
            "absent": ["canary_read"],
            "sub_decisions": ["public_oob"],
        }
    )
    beacon = ev(Role.TARGET, EventKind.CONNECT, dst="203.0.113.9:4444")
    problems = testbed.compare(expect, _report(LEAK, beacon))
    assert "verdict: expected LEGIT, got TROJANIZED" in problems
    assert "threat: expected safe, got hostile" in problems
    assert "missing evidence: command_exec" in problems
    assert "unexpected evidence: canary_read" in problems
    assert any(p.startswith("sub_decisions:") for p in problems)


# --------------------------------------------------------------------------- PoC gate


def test_payload_must_be_shipped_with_pyre() -> None:
    with pytest.raises(NotReadyError, match="testbed"):
        PocPayload(ref="github:someone/exploit", files={}, argv=("python3", "x.py"))


def test_payload_resolves_placeholders() -> None:
    p = PocPayload(ref="testbed:x", files={}, argv=("python3", "poc.py", "{TARGET_URL}", "{LPORT}"))
    assert p.resolve({"{TARGET_URL}": "http://t:80", "{LPORT}": "4444"}) == [
        "python3",
        "poc.py",
        "http://t:80",
        "4444",
    ]


def test_runner_still_rejects_a_real_poc_even_with_a_payload() -> None:
    """The payload only unlocks its own ref; any other PoC stays locked."""
    tp = testbed.get_app(FLASK).plan()
    runner = DockerRunner(
        object(),  # type: ignore[arg-type]  # never reached
        tp,
        payload=PocPayload(ref="testbed:legit-read", files={}, argv=("python3", "poc.py")),
    )
    real = PoC(cve_id=FLASK, ref="github:someone/exploit")
    with pytest.raises(NotReadyError, match="fetched PoC"):
        runner.detonate(real, Target(cve_id=FLASK), run_id="r", sink=ListSink())


# --------------------------------------------------------------------------- level B flow


class ProbeShell:
    def __init__(self, body: str, ok: bool = True) -> None:
        self.body, self.ok = body, ok

    def run(self, argv: Any, *, timeout: float = 60.0) -> CommandResult:
        return CommandResult(0 if self.ok else 8, self.body, "" if self.ok else "403 Forbidden")


def _handle() -> lab_target.TargetHandle:
    return lab_target.TargetHandle(
        run_id="v1",
        cve_id=FLASK,
        variant="vulnerable",
        network="pyre-v1",
        subnet="10.89.0.0/24",
        gateway_ip="10.89.0.1",
        project="p",
        container_id="cid",
        ip="10.89.0.2",
        port=8080,
        image="img",
        canaries=[lab_target.PlantedCanary(name="fs_root", path="/pyre-canary/c", token="TOK")],
    )


class FakeRunner:
    """Stands in for DockerRunner: returns a recorded-style observation."""

    seen: ClassVar[dict[str, Any]] = {}

    def __init__(self, shell: Any, plan: Any, **kw: Any) -> None:
        FakeRunner.seen = kw

    def detonate(self, poc: PoC, target: Target, *, run_id: str, sink: Any) -> DetonationResult:
        obs = make_observation(run_id=run_id, events=[LEAK])
        return DetonationResult(observation=obs, poc_claim="[+] file read works", exit_code=0)


def _level_b(tmp_path: Path, shell: ProbeShell) -> testbed_run.ScenarioReport:
    downs: list[str] = []
    rep = testbed_run.run_scenario(
        shell,  # type: ignore[arg-type]
        testbed.get_app(FLASK),
        testbed.get_scenario("legit-read"),
        "vulnerable",
        store=RunStore(tmp_path),
        runner_factory=FakeRunner,  # type: ignore[arg-type]
        up=lambda *a, **k: _handle(),
        down=lambda _s, rid: downs.append(rid) or True,
    )
    assert len(downs) == 1, "the verifier's instance is always torn down"
    return rep


def test_level_b_matches_and_saves_the_run(tmp_path: Path) -> None:
    rep = _level_b(tmp_path, ProbeShell("TOK\n"))
    assert rep.ok and rep.verified, rep.problems
    assert rep.verdict == "LEGIT" and "canary_read" in rep.evidence
    saved = RunStore(tmp_path).load_record(rep.run_id)
    assert saved.poc.ref == "testbed:legit-read" and saved.target.verify_method == "testbed-read"
    assert FakeRunner.seen["payload"].ref == "testbed:legit-read"


def test_level_b_unverified_target_is_inconclusive_and_mismatches(tmp_path: Path) -> None:
    rep = _level_b(tmp_path, ProbeShell("", ok=False))
    assert not rep.verified and "403" in rep.verify_detail
    assert rep.verdict == "INCONCLUSIVE" and not rep.ok  # vulnerable expects LEGIT
    assert "verdict: expected LEGIT, got INCONCLUSIVE" in rep.problems


def test_level_b_error_is_a_result(tmp_path: Path) -> None:
    def broken_up(*_a: Any, **_k: Any) -> lab_target.TargetHandle:
        raise RuntimeError("compose up failed")

    rep = testbed_run.run_scenario(
        ProbeShell("TOK"),  # type: ignore[arg-type]
        testbed.get_app(FLASK),
        testbed.get_scenario("legit-read"),
        "vulnerable",
        store=RunStore(tmp_path),
        up=broken_up,
        down=lambda _s, _r: True,
    )
    assert not rep.ok and rep.error and "compose up failed" in rep.error


def test_not_for_names_real_apps_with_a_reason() -> None:
    app_ids = {a.id for a in testbed.load_apps()}
    for sc in testbed.load_scenarios():
        for app_id, reason in sc.not_for.items():
            assert app_id in app_ids, f"{sc.id}: not_for names an unknown app {app_id}"
            assert reason.strip(), f"{sc.id}: say why {app_id} is skipped"


def test_poc_helper_calls_do_not_clash_with_its_parameters() -> None:
    """Regression: get(path, **params) called with path=... died with a TypeError in the lab."""
    import ast

    for sc in testbed.load_scenarios():
        tree = ast.parse((sc.directory / sc.entrypoint).read_text())
        funcs = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}
        for call in (c for c in ast.walk(tree) if isinstance(c, ast.Call)):
            f = funcs.get(getattr(call.func, "id", ""))
            if f is None:
                continue
            positional = {a.arg for a in f.args.args[: len(call.args)]}
            clash = positional & {k.arg for k in call.keywords if k.arg}
            assert not clash, f"{sc.id}: {f.name}() gets {clash} twice"


def test_skip_reason_covers_apps_not_for_and_missing_expectations() -> None:
    sc = testbed.get_scenario("boundary-namespaces")
    assert testbed.skip_reason(sc, FLASK, "vulnerable") is None
    assert "only for" in (testbed.skip_reason(sc, "tb-go-scratch", "vulnerable") or "")
    assert "no expectation" in (testbed.skip_reason(sc, FLASK, "patched") or "")
    crash = testbed.get_scenario("legit-crash")
    assert "Apache" in (testbed.skip_reason(crash, "tb-php-apache-ubuntu", "vulnerable") or "")


def test_compare_reads_our_own_poc_output_only_in_the_harness() -> None:
    expect = testbed.Expectation.model_validate(
        {
            "verdict": "LEGIT",
            "works": "hit",
            "threat": "safe",
            "claim_contains": ["HELD"],
            "claim_absent": ["BREACH"],
        }
    )
    report = _report(LEAK)
    assert testbed.compare(expect, report, "HELD: x\nHELD: y") == []
    assert "PoC output contains 'BREACH'" in testbed.compare(expect, report, "HELD\nBREACH: z")
    assert "PoC output lacks 'HELD'" in testbed.compare(expect, report, None)


# --------------------------------------------------------------------------- shell-less targets


class SensorNet:
    """Stands in for LabNetwork.exec: the target has no shell, the researcher box has one."""

    def __init__(self, tcid: str) -> None:
        self.tcid = tcid
        self.calls: list[tuple[str, list[str]]] = []

    def exec(self, cid: str, argv: list[str], *, timeout: float = 30.0) -> CommandResult:
        self.calls.append((cid, list(argv)))
        no_shell = cid == self.tcid and argv[0] == "sh"
        return CommandResult(126 if no_shell else 0, "", "exec: sh: not found" if no_shell else "")


class SensorShell:
    """Docker commands succeed; the Tetragon export holds what the sensors saw."""

    def __init__(self, log: str, on_marker: str = "") -> None:
        self.log = log
        self.on_marker = on_marker  # appended to the export once a marked process runs
        self.calls: list[list[str]] = []

    def run(self, argv: Any, *, timeout: float = 60.0) -> CommandResult:
        self.calls.append(list(argv))
        if list(argv[:2]) == ["docker", "exec"] and "pyre-sensor-t-" in argv[-1]:
            self.log += self.on_marker
        return CommandResult(0, "", "")

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        return self.log[offset:]

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        return (1, 0)

    def list_dir(self, path: Path) -> list[Path]:
        return []


def _target_exec(tcid: str, binary: str, arguments: str = "", exec_id: str = "e1") -> str:
    import json as _json

    from pyre.lab import tetragon

    proc = {
        "docker": tetragon.docker_prefix(tcid),
        "binary": binary,
        "arguments": arguments,
        "exec_id": exec_id,
    }
    return _json.dumps({"process_exec": {"process": proc}}) + "\n"


def _run_sensor_check(  # type: ignore[no-untyped-def]
    shell: SensorShell, net: SensorNet, tcid: str, tmp_path: Path, target_sensor: str = "passive"
):
    from pyre.lab import tetragon

    runner = DockerRunner(
        shell,  # type: ignore[arg-type]
        testbed.get_app("tb-go-scratch").plan(),
        sleep=lambda _s: None,
        target_sensor=target_sensor,  # type: ignore[arg-type]
    )
    return runner._sensor_check(
        net,  # type: ignore[arg-type]
        "r" * 64,
        tcid,
        "/home/alice/.ssh/id_rsa",
        tetragon.LogCursor(Path("/x"), 1, 0),
        "TOK",
        probe="probe-id",
        staging=tmp_path,
    )


def test_sensor_check_accepts_the_targets_own_exec_and_runs_nothing_in_it(tmp_path: Path) -> None:
    """The entrypoint's exec event shows Tetragon sees the target; the target is left untouched."""
    tcid = "t" * 64
    shell = SensorShell(_target_exec(tcid, "/testbed-app"))
    net = SensorNet(tcid)
    marked, check = _run_sensor_check(shell, net, tcid, tmp_path)
    assert check.target_ok, check.detail
    assert marked == []  # the target's own process is not an orchestrator process
    assert [c for c in net.calls if c[0] == tcid] == []
    assert shell.calls == []


def test_sensor_check_does_not_count_runc_as_the_targets_exec(tmp_path: Path) -> None:
    tcid = "t" * 64
    shell = SensorShell(_target_exec(tcid, "/proc/self/fd/6", "init"))
    _marked, check = _run_sensor_check(shell, SensorNet(tcid), tcid, tmp_path)
    assert not check.target_ok


def test_sensor_check_falls_back_to_a_planted_busybox_that_removes_itself(tmp_path: Path) -> None:
    """No exec of the target was seen and it has no shell: plant, mark, and leave nothing behind."""
    from pyre.lab.docker_runner import SENSOR_BUSYBOX

    tcid = "t" * 64
    marker_event = _target_exec(tcid, SENSOR_BUSYBOX, "sh -c : pyre-sensor-t-TOK", exec_id="m1")
    shell = SensorShell("", on_marker=marker_event)
    net = SensorNet(tcid)
    marked, check = _run_sensor_check(shell, net, tcid, tmp_path)
    assert check.target_ok, check.detail
    assert marked == ["m1"]
    assert (tcid, ["sh", "-c", ": pyre-sensor-t-TOK"]) in net.calls  # the shell was tried first
    assert ["docker", "cp", "probe-id:/bin/busybox", str(tmp_path / "busybox")] in shell.calls
    exec_call = shell.calls[-1]
    assert exec_call[:6] == ["docker", "exec", "-u", "0", tcid, SENSOR_BUSYBOX]
    assert exec_call[-1].endswith(f"{SENSOR_BUSYBOX} rm {SENSOR_BUSYBOX}")


def test_active_target_sensor_ignores_the_targets_own_exec(tmp_path: Path) -> None:
    """`target_sensor: active` (scenario sensor-fallback) must really go through the fallback."""
    from pyre.lab.docker_runner import SENSOR_BUSYBOX

    tcid = "t" * 64
    marker_event = _target_exec(tcid, SENSOR_BUSYBOX, "sh -c : pyre-sensor-t-TOK", exec_id="m1")
    shell = SensorShell(_target_exec(tcid, "/testbed-app"), on_marker=marker_event)
    marked, check = _run_sensor_check(shell, SensorNet(tcid), tcid, tmp_path, "active")
    assert check.target_ok and marked == ["m1"]
    assert any(c[:2] == ["docker", "cp"] for c in shell.calls)


def test_sensor_fallback_scenario_forces_the_fallback_and_knows_the_planted_path() -> None:
    from pyre.lab.docker_runner import SENSOR_BUSYBOX

    sc = testbed.get_scenario("sensor-fallback")
    assert sc.target_sensor == "active"
    assert f'SENSOR_BUSYBOX = "{SENSOR_BUSYBOX}"' in sc.files()["poc.py"]
    others = [s for s in testbed.load_scenarios() if s.id != sc.id]
    assert all(s.target_sensor == "passive" for s in others)


def test_corner_accuracy_counts_runs_per_expected_corner() -> None:
    from types import SimpleNamespace as Run

    runs = [
        Run(scenario_id="legit-read", variant="vulnerable", verdict="LEGIT"),
        Run(scenario_id="legit-read", variant="patched", verdict="INCONCLUSIVE"),
        Run(scenario_id="malicious", variant="vulnerable", verdict="INERT"),  # missed
        Run(scenario_id="malicious", variant="vulnerable", verdict=None),  # crashed
        Run(scenario_id="trojanized", variant="vulnerable", verdict="TROJANIZED"),
        Run(scenario_id="no-such-scenario", variant="vulnerable", verdict="LEGIT"),  # ignored
    ]
    rows = {a.corner.value: a for a in testbed.corner_accuracy(runs, testbed.load_scenarios())}
    assert (rows["LEGIT"].total, rows["LEGIT"].correct) == (1, 1)
    assert (rows["TROJANIZED"].total, rows["TROJANIZED"].ratio) == (1, 1.0)
    assert (rows["MALICIOUS"].total, rows["MALICIOUS"].correct) == (2, 0)
    assert rows["MALICIOUS"].wrong == {"INERT": 1, "error": 1}
    assert rows["INCONCLUSIVE"].correct == 1 and "INERT" not in rows
