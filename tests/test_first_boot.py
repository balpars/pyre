"""Saved first boot (`lab/first_boot.py`) against a simulated Docker host; `cp`, `rm` are real."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from test_docker_runner import DockerSim, _detonate, _runner

from pyre import net, target_builder, verify
from pyre.events import ListSink, NotesOnly, ProgressNote, Stage, StageChanged, parse_event
from pyre.lab import docker_runner, first_boot
from pyre.lab import target as lab_target
from pyre.lab.network import LabError
from pyre.lab.shell import CommandResult

REC = Path(__file__).parent / "recordings" / "http"


class BootSim(DockerSim):
    """The target logs "setup done" after `slow` looks at its log."""

    def __init__(self, *, slow: int = 0, up: tuple[str, ...] = (), **kw: str) -> None:
        super().__init__(**kw)  # type: ignore[arg-type]
        self.slow = slow
        self.up = up
        self.image_id = "sha256:one"

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        a = list(argv)
        if a[0] in ("cp", "rm"):
            self.calls.append(a)
            return CommandResult(subprocess.run(a, check=False).returncode)
        res = super().run(argv, timeout=timeout)
        if not res.ok:
            return res
        if a[:3] == ["docker", "image", "inspect"]:
            return CommandResult(0, self.image_id)
        if a[:2] == ["docker", "logs"] and a[-1] == "tgt-1":
            self.slow -= 1
            return CommandResult(0, "" if self.slow >= 0 else "setup done\n")
        if a[0] == "bash":  # the copy out of the container
            made = Path(a[-1]) / Path(a[-2]).name
            made.mkdir()
            (made / "db").write_text(f"saved from {a[-2]}")
        if a[:3] == ["docker", "ps", "-aq"]:
            return CommandResult(0, "c1" if a[-1].split("=")[-1] in self.up else "")
        return res

    def count(self, text: str) -> int:
        return sum(text in " ".join(c) for c in self.calls)


@pytest.fixture
def plan() -> target_builder.TargetPlan:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.entry is not None
    boot = target_builder.FirstBoot(
        data={"apache": ["/etc/app", "/var/lib/app"]}, done_log="setup done"
    )
    return tp.model_copy(update={"entry": tp.entry.model_copy(update={"first_boot": boot})})


def _mounts(sim: BootSim, tp: target_builder.TargetPlan, tmp: Path, run: str) -> dict[str, str]:
    return _all_mounts(sim, tp, tmp, run).get("apache", {})


def _all_mounts(
    sim: BootSim, tp: target_builder.TargetPlan, tmp: Path, run: str
) -> dict[str, dict[str, str]]:
    return first_boot.mounts(
        sim,  # type: ignore[arg-type]
        tp,
        "vulnerable",
        workdir=tmp / "work" / run,
        root=tmp / "saved",
        work_root=tmp / "work",
        sleep=lambda _: None,
    )


def test_boots_once_and_every_run_gets_its_own_copy(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    sim = BootSim(slow=2, up=("r1",))
    one = _mounts(sim, plan, tmp_path, "r1")
    assert list(one.values()) == ["/etc/app", "/var/lib/app"]
    assert sim.count("up -d --build") == 1
    # waited for the setup, then a clean stop, then the copy, then the teardown
    assert sim.index("docker logs tgt-1") < sim.index("docker stop") < sim.index("docker cp")
    assert sim.index("docker cp") < sim.index("down -v")
    # no canary and no PoC in the saved boot
    assert sim.count("alice") == 0
    assert sim.count("docker cp") == 2

    (Path(next(iter(one))) / "db").write_text("changed by a PoC")
    two = _mounts(sim, plan, tmp_path, "r2")
    assert sim.count("up -d --build") == 1
    assert (Path(next(iter(two))) / "db").read_text() == "saved from tgt-1:/etc/app"


def test_a_new_image_is_booted_again_and_replaces_the_old_copy(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    sim = BootSim()
    _mounts(sim, plan, tmp_path, "r1")
    sim.image_id = "sha256:two"
    _mounts(sim, plan, tmp_path, "r2")
    assert sim.count("up -d --build") == 2
    assert len(list((tmp_path / "saved").iterdir())) == 1


@pytest.mark.parametrize("fail", ["docker stop", "tgt-1:/var/lib/app", "up -d"])
def test_a_failed_boot_saves_nothing_and_is_torn_down(
    plan: target_builder.TargetPlan, tmp_path: Path, fail: str
) -> None:
    sim = BootSim(fail=fail)
    with pytest.raises(LabError):
        _mounts(sim, plan, tmp_path, "r1")
    assert list((tmp_path / "saved").iterdir()) == []
    assert sim.count("down -v") == 1


def test_a_setup_that_never_finishes_is_an_error(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    with pytest.raises(LabError, match="setup did not finish"):
        _mounts(BootSim(slow=10_000), plan, tmp_path, "r1")


def test_copies_of_killed_runs_go_but_a_running_target_keeps_its_own(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    for run in ("killed", "kept"):
        (tmp_path / "work" / run / first_boot.COPY_DIR).mkdir(parents=True)
    _mounts(BootSim(up=("kept",)), plan, tmp_path, "r1")
    assert not (tmp_path / "work" / "killed" / first_boot.COPY_DIR).exists()
    assert (tmp_path / "work" / "kept" / first_boot.COPY_DIR).exists()


def test_targets_without_one_are_left_alone(tmp_path: Path) -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    sim = BootSim()
    assert _mounts(sim, tp, tmp_path, "r1") == {}
    assert sim.calls == []


def test_the_copy_is_mounted_in_the_target(plan: target_builder.TargetPlan, tmp_path: Path) -> None:
    staged = lab_target.stage_compose(
        plan,
        "vulnerable",
        network="n",
        run_id="r1",
        workdir=tmp_path,
        resolv=tmp_path / "resolv.conf",
        data={"apache": {"/w/first-boot/0": "/etc/app"}},
    )
    svc = yaml.safe_load(staged.path.read_text())["services"][staged.service]
    assert "/w/first-boot/0:/etc/app" in svc["volumes"]


def test_only_targets_with_a_saved_boot_get_a_new_verification_key(
    plan: target_builder.TargetPlan, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    seen: list[str] = []
    real = verify.json.dumps
    monkeypatch.setattr(verify.json, "dumps", lambda o, **k: seen.append(real(o, **k)) or seen[-1])
    assert verify.cache_key(plain, {}) != verify.cache_key(plan, {})
    assert "first_boot" not in seen[0]


@pytest.mark.parametrize("path", ["etc/app", "/etc/../x", "/a b", "/a:ro", "/"])
def test_paths_that_could_change_the_mount_are_refused(path: str) -> None:
    with pytest.raises(ValueError, match="plain absolute paths"):
        target_builder.FirstBoot(data={"web": [path]})


def test_helper_services_are_stopped_after_the_target_and_saved_too(tmp_path: Path) -> None:
    from pyre import testbed

    tp = testbed.get_app("tb-flask-store").plan()
    assert tp.entry is not None and tp.entry.service is not None
    main = tp.entry.service
    boot = target_builder.FirstBoot(data={main: ["/data"], "store": ["/var/lib/redis"]})
    tp = tp.model_copy(update={"entry": tp.entry.model_copy(update={"first_boot": boot})})
    sim = BootSim()
    got = _all_mounts(sim, tp, tmp_path, "r1")
    assert [list(got[s].values()) for s in (main, "store")] == [["/data"], ["/var/lib/redis"]]
    assert sim.index("docker stop -t 120 tgt-1") < sim.index("docker stop -t 120 dep-store")
    assert sim.count("dep-store:/var/lib/redis") == 1


def test_the_person_watching_is_told_once_why_it_takes_minutes(
    plan: target_builder.TargetPlan, tmp_path: Path
) -> None:
    said: list[str] = []
    for run in ("r1", "r2"):
        first_boot.mounts(
            BootSim(up=("r1",)),  # type: ignore[arg-type]
            plan,
            "vulnerable",
            workdir=tmp_path / "work" / run,
            root=tmp_path / "saved",
            work_root=tmp_path / "work",
            sleep=lambda _: None,
            say=said.append,
        )
    assert len(said) == 1 and "First start" in said[0]


def test_a_side_run_passes_on_only_its_notes() -> None:
    out = ListSink()
    sink = NotesOnly(out, "main")
    sink.emit(StageChanged(run_id="verify", stage=Stage.TARGET))
    sink.emit(ProgressNote(run_id="verify", text="booting"))
    assert [parse_event(e.model_dump_json()) for e in out.events] == out.events
    assert [(e.run_id, e.type) for e in out.events] == [("main", "note")]


def test_every_run_waits_for_the_setup_before_the_poc(
    plan: target_builder.TargetPlan, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GitLab answers before its setup commands are over; in the measured window they are a HIT."""
    monkeypatch.setattr(docker_runner, "WORK_ROOT", tmp_path / "work")
    monkeypatch.setattr(first_boot, "mounts", lambda *_a, **_k: {})
    sim = BootSim(slow=3)
    _detonate(_runner(sim, plan, tmp_path, None), "pyre:null-poc")
    assert sim.count("docker logs tgt-1") == 4
    looks = [i for i, c in enumerate(sim.calls) if c == ["docker", "logs", "tgt-1"]]
    assert looks[-1] < sim.index("tcpdump") < sim.index("-u alice")
