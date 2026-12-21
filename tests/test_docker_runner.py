"""The detonation lifecycle (DockerRunner.detonate) against a simulated Docker host.

`DockerSim` answers each docker/nsenter/ip command the way a lab host would (ids, IPs, the
gateway's ready line) and records every call, so the order of the lifecycle and its invariants
can be checked without a lab: the PoC runs as alice under `timeout` with its placeholders
resolved, the target is always torn down (also when a step fails), the network always goes last.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from pyre import net, target_builder
from pyre.artifacts import PoC, Target
from pyre.errors import NotReadyError
from pyre.events import NullSink
from pyre.lab import docker_runner
from pyre.lab.docker_runner import DockerRunner, PocPayload, poc_exec_argv
from pyre.lab.network import LabError
from pyre.lab.shell import CommandResult
from pyre.packages import PackageFile, PackageSet

REC = Path(__file__).parent / "recordings" / "http"

IPS = {
    "tgt-1": "10.89.0.10",
    "researcher": "10.89.0.20",
    "probe": "10.89.0.30",
    "dep-store": "10.89.0.201",
}
HELPERS = {"store"}  # helper services of the testbed app tb-flask-store


class _Bg:
    def stop(self) -> None:
        pass


class DockerSim:
    def __init__(self, *, fail: str | None = None, finished: tuple[str, ...] = ()) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail  # a substring: the first command containing it fails
        self.finished = finished  # helper services that already exited (one-shot inits)

    def _id_for(self, argv: Sequence[str]) -> str:
        name = argv[argv.index("--name") + 1]
        return name.rsplit("-", 1)[-1] if "-" in name else name

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        a = list(argv)
        self.calls.append(a)
        line = " ".join(a)
        if self.fail and self.fail in line:
            self.fail = None
            return CommandResult(1, "", "simulated failure")
        if a[:3] == ["docker", "run", "-d"] or a[:2] == ["docker", "create"]:
            return CommandResult(0, self._id_for(a), "")
        if a[:2] == ["docker", "logs"]:
            return CommandResult(0, '{"kind":"ready"}\n', "")
        if a[:3] == ["docker", "inspect", "-f"]:
            fmt, cid = a[3], a[-1]
            if "Pid" in fmt:
                return CommandResult(0, "4242", "")
            if "IPAddress" in fmt:
                return CommandResult(0, IPS.get(cid, "10.89.0.99"), "")
            if "State.Running" in fmt:
                return CommandResult(0, "true 0 0", "")
        if a[:2] == ["docker", "compose"] and "ps" in a:
            svc = a[-1]
            if svc not in HELPERS:
                return CommandResult(0, "tgt-1", "")
            return CommandResult(0, "" if svc in self.finished else f"dep-{svc}", "")
        if a[:1] == ["nsenter"] and a[-3:] == ["link", "show", "eth0"]:
            return CommandResult(0, "5: eth0@if7: <BROADCAST> mtu 1500", "")
        if a == ["ip", "-o", "link"]:
            return CommandResult(0, "7: vethabc@if5: <BROADCAST> mtu 1500", "")
        if "wget" in a and "-S" in a:  # readiness: the probe sees the target answer
            return CommandResult(0, "", "  HTTP/1.1 200 OK\n")
        if a[:2] == ["docker", "top"]:
            return CommandResult(0, "PID COMMAND\n1 sleep infinity", "")
        if "timeout" in a and "alice" in a:
            return CommandResult(0, "poc says hi", "")
        return CommandResult(0, "", "")

    def spawn(self, argv: Sequence[str]) -> _Bg:
        self.calls.append(["spawn", *argv])
        return _Bg()

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        return None

    def file_size(self, path: Path) -> int | None:
        return None

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        return None

    def list_dir(self, path: Path) -> list[Path]:
        return []

    def is_root(self) -> bool:
        return False

    def machine(self) -> str:
        return "x86_64"

    def index(self, pred: str) -> int:
        return next(i for i, c in enumerate(self.calls) if pred in " ".join(c))


@pytest.fixture
def plan() -> target_builder.TargetPlan:
    return target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))


def _runner(
    sim: DockerSim, plan: target_builder.TargetPlan, tmp_path: Path, payload: PocPayload | None
) -> DockerRunner:
    return DockerRunner(
        shell=sim,  # type: ignore[arg-type]
        plan=plan,
        raw_root=tmp_path / "runs",
        payload=payload,
        baseline_s=0,
        settle_s=0,
        sleep=lambda _: None,
    )


def _detonate(runner: DockerRunner, ref: str) -> object:
    return runner.detonate(
        PoC(cve_id="CVE-2021-41773", ref=ref, language="python"),
        Target(cve_id="CVE-2021-41773", ref="vulhub/httpd:2.4.49"),
        run_id="r-sim",
        sink=NullSink(),
    )


@pytest.fixture(autouse=True)
def _work_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker_runner, "WORK_ROOT", tmp_path / "work")


def test_lifecycle_order_and_poc_command(plan: target_builder.TargetPlan, tmp_path: Path) -> None:
    payload = PocPayload(
        ref="corpus:cve-2021-41773/legit",
        files={"poc.py": "print('x')\r\n"},
        argv=("python3", "poc.py", "{TARGET_URL}", "{LHOST}"),
        timeout_s=20,
    )
    sim = DockerSim()
    result = _detonate(_runner(sim, plan, tmp_path, payload), payload.ref)

    order = [
        sim.index("docker network create"),
        sim.index("compose -p"),
        sim.index("canary"),  # canaries copied into the target
        sim.index("spawn tcpdump"),  # target capture: after planting, so no token in a flow
        sim.index("-researcher"),  # researcher box created
        sim.index("timeout -k 3"),  # the PoC
        sim.index("down -v"),
        sim.index("docker network rm"),
    ]
    assert order == sorted(order)
    poc = next(c for c in sim.calls if "timeout" in c and "alice" in c)
    assert poc == poc_exec_argv(
        "researcher", ["python3", "poc.py", "http://10.89.0.10:80", "10.89.0.20"], 20
    )
    # byte-exact staging (CRLF kept) before the copy into the box
    staged = tmp_path / "work" / "r-sim" / "poc" / "poc.py"
    assert staged.read_bytes() == b"print('x')\r\n"
    obs = result.observation  # type: ignore[attr-defined]
    assert obs.target_hosts == ["10.89.0.10"] and obs.researcher_host == "10.89.0.20"
    assert next(iter(obs.canaries)).startswith("/") and result.poc_claim == "poc says hi"  # type: ignore[attr-defined]
    assert (tmp_path / "runs" / "r-sim" / "raw" / "raw.json").exists()


def test_probe_requests_send_an_accept_header(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    # BusyBox wget sends no Accept header; Vite 4 answers `/` with 404 to such a request.
    payload = PocPayload(ref="corpus:cve-2021-41773/legit", files={"poc.py": ""}, argv=("true",))
    sim = DockerSim()
    _detonate(_runner(sim, plan, tmp_path, payload), payload.ref)
    wgets = [c for c in sim.calls if "wget" in c]
    assert wgets and all("Accept: */*" in c for c in wgets)


def test_target_and_network_torn_down_when_a_step_fails(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    sim = DockerSim(fail="compose -p")  # the first compose command (up) fails
    with pytest.raises(LabError, match="compose up"):
        _detonate(_runner(sim, plan, tmp_path, None), "pyre:null-poc")
    lines = [" ".join(c) for c in sim.calls]
    assert any("down -v" in x for x in lines)
    assert lines[-1].startswith("docker network rm")
    assert not any("timeout -k 3" in x for x in lines)  # nothing ran


def test_fetched_poc_never_runs(plan: target_builder.TargetPlan, tmp_path: Path) -> None:
    sim = DockerSim()
    with pytest.raises(NotReadyError, match="disabled"):
        _detonate(_runner(sim, plan, tmp_path, None), "github:someone/poc")
    assert sim.calls == []


def test_payload_path_outside_work_is_refused(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    payload = PocPayload(ref="testbed:x", files={"../../evil.sh": "x"}, argv=("sh", "evil.sh"))
    sim = DockerSim()
    with pytest.raises(LabError, match="invalid PoC file path"):
        _detonate(_runner(sim, plan, tmp_path, payload), payload.ref)
    assert " ".join(sim.calls[-1]).startswith("docker network rm")


def test_helper_services_are_target_side(tmp_path: Path) -> None:
    from pyre import testbed

    tb_plan = testbed.get_app("tb-flask-store").plan()
    payload = PocPayload(ref="testbed:x", files={"poc.py": "x"}, argv=("python3", "poc.py"))
    sim = DockerSim()
    result = _detonate(_runner(sim, tb_plan, tmp_path, payload), payload.ref)
    obs = result.observation  # type: ignore[attr-defined]
    assert obs.target_hosts == ["10.89.0.10", "10.89.0.201"]  # the store is target side
    lines = [" ".join(c) for c in sim.calls]
    assert any("dep-store" in x and "State.Pid" in x for x in lines)  # routed via the gateway
    assert not any(x.startswith("docker diff dep-store") for x in lines)  # helpers not diffed
    assert any("State.Running" in x and x.endswith("dep-store") for x in lines)
    raw = (tmp_path / "runs" / "r-sim" / "raw" / "raw.json").read_text()
    assert '"dep-store"' in raw


def test_a_finished_one_shot_helper_is_left_out(tmp_path: Path) -> None:
    from pyre import testbed

    tb_plan = testbed.get_app("tb-flask-store").plan()
    sim = DockerSim(finished=("store",))
    result = _detonate(_runner(sim, tb_plan, tmp_path, None), "pyre:null-poc")
    assert result.observation.target_hosts == ["10.89.0.10"]  # type: ignore[attr-defined]


def test_an_uploaded_poc_is_staged_byte_exact_with_its_exec_bits(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    files = {"run.sh": b"#!/bin/sh\necho hi\r\n", "x.jar": b"PK\x03\x04\xff", "a/b.py": b"x"}
    payload = PocPayload(ref="upload:0123456789ab", files=files, argv=("sh", "run.sh"))
    stage = tmp_path / "stage"
    _runner(DockerSim(), plan, tmp_path, payload)._stage_payload(payload, "rcid", stage)
    assert {
        p.relative_to(stage).as_posix(): p.read_bytes() for p in stage.rglob("*") if p.is_file()
    } == files
    assert (stage / "run.sh").stat().st_mode & 0o111 and not (
        stage / "x.jar"
    ).stat().st_mode & 0o111


def _with_packages(files: dict[str, str]) -> PocPayload:
    pkgs = PackageSet(("six",), (PackageFile("six", "1.0", "six-1.0.tar.gz", b"x"),))
    return PocPayload(ref="upload:ab", files=files, argv=("python3", "poc.py"), packages=pkgs)


def test_nothing_of_the_poc_is_in_the_box_while_its_environment_is_made(
    plan: target_builder.TargetPlan, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(docker_runner, "WORK_ROOT", tmp_path / "work")
    sim = DockerSim()
    _detonate(_runner(sim, plan, tmp_path, _with_packages({"venv.py": "steal()"})), "upload:ab")
    assert sim.index("python3 -I -m venv") < sim.index("researcher:/work/")
    install = next(c for c in sim.calls if "--no-index" in c)
    assert install[install.index("pip") - 2 : install.index("pip")] == ["-I", "-m"]


def test_a_poc_cannot_bring_the_environment_itself(
    plan: target_builder.TargetPlan, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(docker_runner, "WORK_ROOT", tmp_path / "work")
    payload = _with_packages({"a/../.venv/lib/x.pth": "import os"})
    with pytest.raises(LabError, match="own .venv"):
        _detonate(_runner(DockerSim(), plan, tmp_path, payload), "upload:ab")


def test_files_the_poc_changed_in_its_environment() -> None:
    before = {"a.py": "10 1.0", "b.pth": "5 1.0"}
    after = {"a.py": "10 2.0", "b.pth": "5 1.0", "evil.pth": "9 2.0"}
    assert docker_runner._changed_files(before, after) == {"a.py", "evil.pth"}
