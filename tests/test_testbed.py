"""Testbed apps: loading, the plan they produce, and the level A check with a fake shell."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from pyre import target_builder, testbed
from pyre.errors import InputError, NotReadyError
from pyre.lab import target as lab_target
from pyre.lab import testbed_check
from pyre.lab.shell import CommandResult

FLASK = "tb-flask-debian"
# Dependency installs and builds: the variant build argument must come after all of them.
_HEAVY = re.compile(
    r"apt-get install|apk add|dnf install|npm (install|ci)|pip install|go build|javac",
    re.IGNORECASE,
)


def test_repo_apps_load_and_are_consistent() -> None:
    apps = testbed.load_apps()
    assert FLASK in {a.id for a in apps}
    for app in apps:
        assert app.directory.name == app.name
        dockerfile = (app.directory / "Dockerfile").read_text()
        assert "ARG PYRE_VARIANT" in dockerfile, f"{app.id}: Dockerfile must take PYRE_VARIANT"
        assert app.smoke, f"{app.id}: at least one smoke request"
        assert set(app.variants) <= {"vulnerable", "patched"}


def test_variant_arg_comes_after_the_heavy_layers() -> None:
    """Both variants share the cached dependency layers (the patched build takes seconds)."""
    for app in testbed.load_apps():
        lines = (app.directory / "Dockerfile").read_text().splitlines()
        arg = next(i for i, line in enumerate(lines) if line.startswith("ARG PYRE_VARIANT"))
        heavy = [i for i, line in enumerate(lines) if _HEAVY.search(line)]
        assert heavy and max(heavy) < arg, (
            f"{app.id}: move ARG PYRE_VARIANT after line {max(heavy)}"
        )


def test_plan_is_ready_and_uses_build_arg_variants() -> None:
    tp = testbed.get_app(FLASK).plan()
    assert tp.status == "ready" and tp.variant_by == "build_arg"
    assert tp.variants == {
        "vulnerable": "pyre-testbed/flask-debian:vulnerable",
        "patched": "pyre-testbed/flask-debian:patched",
    }
    assert tp.env is not None
    assert {"Dockerfile", "app.py", "requirements.txt"} <= set(tp.env.files)
    assert "testbed.yaml" not in tp.env.files


@pytest.mark.parametrize("variant", ["vulnerable", "patched"])
def test_render_compose_sets_variant_and_lab_rules(variant: str) -> None:
    tp = testbed.get_app(FLASK).plan()
    rw = target_builder.render_compose(tp, variant, network="pyre-x", run_id="r1")  # type: ignore[arg-type]
    svc = rw.compose["services"]["app"]
    assert svc["build"]["args"]["PYRE_VARIANT"] == variant
    assert svc["image"] == f"pyre-testbed/flask-debian:{variant}"
    assert svc["platform"] == "linux/amd64" and svc["networks"] == ["pyre-x"]
    assert svc["labels"]["pyre.variant"] == variant and svc["labels"]["pyre.cve"] == FLASK
    assert "ports" not in svc
    assert rw.files["Dockerfile"].startswith("# PYRE testbed app")  # FROM untouched


def test_mitigated_variant_is_not_offered() -> None:
    tp = testbed.get_app(FLASK).plan()
    with pytest.raises(NotReadyError):
        target_builder.render_compose(tp, "mitigated", network="n", run_id="r")


def test_stage_compose_writes_the_build_context(tmp_path: Path) -> None:
    tp = testbed.get_app(FLASK).plan()
    staged = lab_target.stage_compose(
        tp, "patched", network="n", run_id="r", workdir=tmp_path, resolv=tmp_path / "resolv"
    )
    path = staged.path
    compose = yaml.safe_load(path.read_text())
    assert staged.service == "app"
    assert compose["services"]["app"]["build"]["args"]["PYRE_VARIANT"] == "patched"
    assert (path.parent / "app.py").is_file() and (path.parent / "requirements.txt").is_file()


def test_app_with_a_helper_brings_it_up_beside_the_app(tmp_path: Path) -> None:
    tp = testbed.get_app("tb-flask-store").plan()
    staged = lab_target.stage_compose(
        tp, "patched", network="n", run_id="r", workdir=tmp_path, resolv=tmp_path / "resolv",
        subnet="10.89.7.0/24",
    )  # fmt: skip
    compose = yaml.safe_load(staged.path.read_text())
    app, store = compose["services"]["app"], compose["services"]["store"]
    assert staged.service == "app" and staged.dependencies == ["store"]
    assert app["build"]["args"]["PYRE_VARIANT"] == "patched" and app["depends_on"] == ["store"]
    assert "args" not in store["build"] and store["image"] == "pyre-testbed/flask-store-helper:1"
    assert "store:10.89.7.201" in app["extra_hosts"]
    assert store["labels"]["pyre.role"] == "dependency"
    assert (staged.path.parent / "store" / "store.py").is_file()


def test_helper_must_build_inside_the_app(tmp_path: Path) -> None:
    _write_app(tmp_path, "h", helpers={"db": {"build": {"context": "../.."}}})
    with pytest.raises(InputError, match="helper 'db'"):
        testbed.load_apps(tmp_path)


def _write_app(root: Path, name: str, **overrides: Any) -> Path:
    d = root / "apps" / name
    d.mkdir(parents=True)
    (d / "Dockerfile").write_text("FROM alpine:3.20\nARG PYRE_VARIANT=vulnerable\n")
    data = {
        "id": f"tb-{name}",
        "title": name,
        "base": "alpine:3.20",
        "target": {"port": 80},
        "smoke": [{"path": "/"}],
        **overrides,
    }
    (d / "testbed.yaml").write_text(yaml.safe_dump(data))
    return d


def test_id_must_match_the_directory(tmp_path: Path) -> None:
    _write_app(tmp_path, "one", id="tb-other")
    with pytest.raises(InputError, match="directory name"):
        testbed.load_apps(tmp_path)


def test_unknown_app(tmp_path: Path) -> None:
    _write_app(tmp_path, "one")
    with pytest.raises(InputError, match="tb-one"):
        testbed.get_app("tb-two", tmp_path)


def test_build_context_rejects_symlinks_and_binaries(tmp_path: Path) -> None:
    d = _write_app(tmp_path, "one")
    (d / "link").symlink_to(d / "Dockerfile")
    with pytest.raises(InputError, match="symlink"):
        testbed.load_apps(tmp_path)[0].plan()
    (d / "link").unlink()
    (d / "blob.bin").write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(InputError, match="text"):
        testbed.load_apps(tmp_path)[0].plan()


# --------------------------------------------------------------------------- level A check


class FakeShell:
    """Answers the docker commands the check sends after bring-up."""

    def __init__(self, *, token: str, body: str, arch: str = "amd64", left: str = "") -> None:
        self.token, self.body, self.arch, self.left = token, body, arch, left
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        a = list(argv)
        self.calls.append(a)
        if a[:2] == ["docker", "cp"]:
            return CommandResult(0, f"canary.txt\0{self.token}\n", "")
        if a[:2] == ["docker", "exec"]:
            body = self.body if a[-1].endswith("/") else "ok\n"
            return CommandResult(0, body, "  HTTP/1.1 200 OK\n")
        if a[:3] == ["docker", "image", "inspect"]:
            info = [{"Os": "linux", "Architecture": self.arch, "Size": 123_400_000}]
            return CommandResult(0, json.dumps(info), "")
        if a[:3] == ["docker", "ps", "-aq"]:
            return CommandResult(0, self.left, "")
        return CommandResult(0, "", "")


def _handle(token: str) -> lab_target.TargetHandle:
    return lab_target.TargetHandle(
        run_id="r1",
        cve_id=FLASK,
        variant="vulnerable",
        network="pyre-r1",
        subnet="10.89.0.0/24",
        gateway_ip="10.89.0.1",
        project="pyre-r1",
        container_id="cid",
        ip="10.89.0.2",
        port=8080,
        image="pyre-testbed/flask-debian:vulnerable",
        canaries=[lab_target.PlantedCanary(name="fs_root", path="/pyre-canary/c", token=token)],
        ready_after_s=4.2,
    )


def _run(shell: FakeShell, *, up_error: Exception | None = None) -> testbed_check.BringUpReport:
    downs: list[str] = []

    def up(*_a: Any, **kw: Any) -> lab_target.TargetHandle:
        assert kw["keep"] is True  # the check needs the target running between steps
        if up_error:
            raise up_error
        return _handle(shell.token)

    def down(_shell: Any, run_id: str) -> bool:
        downs.append(run_id)
        return True

    rep = testbed_check.check(
        shell,  # type: ignore[arg-type]
        testbed.get_app(FLASK),
        "vulnerable",
        run_id="r1",
        up=up,
        down=down,
        sleep=lambda _s: None,
    )
    assert downs == ["r1"], "teardown must always run"
    return rep


def test_check_passes_when_everything_answers() -> None:
    rep = _run(FakeShell(token="TOK", body='{"app":"flask-debian","variant":"vulnerable"}'))
    assert rep.ok, rep.steps
    assert [s.name for s in rep.steps] == ["bring_up", "canaries", "smoke", "image", "teardown"]
    assert (rep.os, rep.arch, rep.size_mb, rep.ready_after_s) == ("linux", "amd64", 123.4, 4.2)


def test_check_fails_on_wrong_variant_in_the_response() -> None:
    rep = _run(FakeShell(token="TOK", body='{"app":"flask-debian","variant":"patched"}'))
    assert not rep.ok
    smoke = next(s for s in rep.steps if s.name == "smoke")
    assert not smoke.ok and '"variant":"vulnerable"' in smoke.detail
    assert "image" not in [s.name for s in rep.steps]  # later steps stop, teardown does not
    assert rep.steps[-1].name == "teardown" and rep.steps[-1].ok


def test_check_fails_when_bring_up_fails_but_still_tears_down() -> None:
    rep = _run(FakeShell(token="TOK", body=""), up_error=RuntimeError("compose up: build failed"))
    assert not rep.ok
    assert [s.name for s in rep.steps] == ["bring_up", "teardown"]
    assert "build failed" in rep.steps[0].detail


def test_check_fails_on_non_amd64_image() -> None:
    shell = FakeShell(token="TOK", body='"variant":"vulnerable"', arch="arm64")
    rep = _run(shell)
    assert not rep.ok and "amd64" in next(s for s in rep.steps if s.name == "image").detail


def test_check_reports_leftovers_after_teardown() -> None:
    rep = _run(FakeShell(token="TOK", body='"variant":"vulnerable"', left="abc123"))
    assert not rep.ok and "abc123" in rep.steps[-1].detail
