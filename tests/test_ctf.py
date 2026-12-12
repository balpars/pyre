"""CTF lab: challenge from a clean check, package, solve script, lab proof (fake shell), tunnels."""

from __future__ import annotations

import subprocess
import sys
import threading
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from test_clean_check import _built, _plan

from pyre import clean_check as cc
from pyre import ctf
from pyre.lab import ctf_run
from pyre.lab.shell import CommandResult
from pyre.runstore import RunStore
from pyre.web.labconn import LabConfig, connection
from pyre.web.tunnels import Tunnels, ssh_forward_command


def _challenge(**kw: object) -> ctf.Challenge:
    return ctf.make_challenge(
        _built(),
        service="apache",
        image="vulhub/httpd:2.4.49",
        patched_image="httpd:2.4.51",
        port=80,
        **kw,  # type: ignore[arg-type]
    )


# ---------- the challenge ----------


def test_challenge_reads_the_flag_where_the_check_read_the_canary() -> None:
    ch = _challenge()
    assert ch.flag.startswith("PYRE{") and len(ch.flag) == 38
    assert ch.flag_path == "/flag.txt"
    assert [r.target for r in ch.solve_requests] == ["/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/flag.txt"]
    assert ch.cve_id in ch.hints[-1] and ch.cve_id not in ch.description
    assert not ch.validated  # nothing proven in the lab yet


def test_flags_and_ids_are_random() -> None:
    a, b = _challenge(), _challenge()
    assert a.flag != b.flag and a.id != b.id
    assert ctf.check_id(a.id) == a.id


def test_only_a_validated_file_read_check_makes_a_challenge() -> None:
    check = _built()
    with pytest.raises(ctf.CtfError, match="not validated"):
        ctf.make_challenge(
            check.model_copy(update={"validation": []}),
            service="apache", image="i", patched_image=None, port=80,
        )  # fmt: skip
    with pytest.raises(ctf.CtfError, match="does not read a file"):
        ctf.solve_requests(check.model_copy(update={"variables": {}}), "/flag.txt")
    for bad in ("flag.txt", "/../etc/shadow", "/a b"):
        with pytest.raises(ctf.CtfError, match="invalid flag path"):
            _challenge(flag_path=bad)


def test_flag_check() -> None:
    ch = _challenge()
    assert ch.check_flag(ch.flag) and ch.check_flag(f"  {ch.flag}\n")
    assert not ch.check_flag("PYRE{" + "0" * 32 + "}")


def test_invalid_challenge_ids_are_refused() -> None:
    for bad in ("../x", "cve-2021-41773", "cve-2021-41773-XYZ123", "x" * 50):
        with pytest.raises(ctf.CtfError):
            ctf.check_id(bad)


# ---------- the package ----------


def test_package_compose_publishes_on_loopback_and_mounts_the_flag_read_only() -> None:
    ch = _challenge()
    svc = {"build": ".", "networks": ["pyre-x"], "labels": {"pyre.run": "r"}, "platform": "p"}
    doc = yaml.safe_load(ctf.package_compose("apache", svc, challenge=ch, build_dir="./target"))
    out = doc["services"]["apache"]
    assert out["build"] == "./target" and "networks" not in out
    assert out["ports"] == ["127.0.0.1:${PYRE_CTF_PORT:-8080}:80"]
    assert out["volumes"] == ["./flag.txt:/flag.txt:ro"]
    assert out["labels"] == {"pyre.ctf": ch.id}


class _Server(BaseHTTPRequestHandler):
    flag = ""

    def do_GET(self) -> None:
        hit = self.path.endswith("/flag.txt") and ".%2e" in self.path
        body = (self.flag if hit else "<html>It works!</html>").encode()
        self.send_response(200 if hit else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_a: object) -> None:
        pass


@pytest.mark.parametrize("serves_flag", [True, False])
def test_solve_script_gets_the_flag_byte_for_byte(tmp_path: Path, serves_flag: bool) -> None:
    ch = _challenge()
    _Server.flag = ch.flag if serves_flag else "nothing here"
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        script = tmp_path / "solve.py"
        script.write_text(ctf.solve_script(ch))
        res = subprocess.run(
            [sys.executable, "-I", str(script), "127.0.0.1", str(server.server_address[1])],
            capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
    finally:
        server.shutdown()
    if serves_flag:
        assert res.returncode == 0 and res.stdout.strip() == ch.flag
    else:
        assert res.returncode == 1 and "no flag" in res.stderr


def test_writeup_has_the_proof_and_no_flag() -> None:
    ch = _challenge().model_copy(
        update={
            "validation": [
                ctf.SolveRun(variant="vulnerable", flag_found=True),
                ctf.SolveRun(variant="patched", flag_found=False),
            ]
        }
    )
    text = ctf.writeup(ch, _built())
    assert "| vulnerable | `vulhub/httpd:2.4.49` | flag |" in text
    assert "| patched | `httpd:2.4.51` | no flag |" in text
    assert ch.flag not in text and "PoC's code" in text


# ---------- the lab proof, with a fake shell ----------


class FakeShell:
    """docker compose always works; the solve finds the flag only on the vulnerable machine."""

    def __init__(self, patched_leaks: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.patched_leaks = patched_leaks
        self.up: dict[str, str] = {}  # port -> compose project

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] == "env" and "up" in argv:
            port = argv[1].split("=", 1)[1]
            self.up[port] = argv[argv.index("-p") + 1]
            return CommandResult(0, "", "")
        if argv[0] == "python3":
            proj = self.up.get(argv[-1], "")
            pkg = Path(argv[1]).parents[1]
            flag = (pkg / "flag.txt").read_text().strip()
            leaks = proj.endswith("check-vul") or (self.patched_leaks and "check-pat" in proj)
            return CommandResult(0 if leaks else 1, flag + "\n" if leaks else "", "")
        return CommandResult(0, "", "")


def _store_with_check(tmp_path: Path) -> tuple[RunStore, str]:
    store = RunStore(tmp_path / "runs")
    run_id = "20261203T053012Z-cve-2021-41773-a12f4b"
    clean = store.run_dir(run_id) / "clean"
    clean.mkdir(parents=True)
    (clean / "check.json").write_text(_built().model_dump_json())
    return store, run_id


def test_build_stages_the_package_and_proves_the_solve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ctf_run, "wait_ready", lambda *a, **k: 0.0)
    store, run_id = _store_with_check(tmp_path)
    shell = FakeShell()
    lines: list[str] = []
    ch, pkg = ctf_run.build(run_id, store, _plan(), shell, progress=lines.append)  # type: ignore[arg-type]
    assert ch.validated
    assert [(r.variant, r.flag_found) for r in ch.validation] == [
        ("vulnerable", True),
        ("patched", False),
    ]
    files = {p.relative_to(pkg).as_posix() for p in pkg.rglob("*") if p.is_file()}
    assert {"docker-compose.yml", "flag.txt", "challenge.json", "challenge.yaml", "README.md",
            "solve/solve.py", "solve/WRITEUP.md", "target/Dockerfile"} <= files  # fmt: skip
    assert not any(f.startswith(".check-") for f in files)  # the patched copy is removed
    assert "target/docker-compose.yml" not in files  # the environment's own compose is not shipped
    assert (pkg / "flag.txt").read_text().strip() == ch.flag
    downs = [c for c in shell.calls if "down" in c]
    assert len(downs) == 2  # every proof machine is torn down
    assert ctf_run.find(store, ch.id) == pkg
    assert any("got the flag" in line for line in lines)


def test_a_solve_that_also_works_on_the_patched_build_is_not_proven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ctf_run, "wait_ready", lambda *a, **k: 0.0)
    store, run_id = _store_with_check(tmp_path)
    ch, _ = ctf_run.build(run_id, store, _plan(), FakeShell(patched_leaks=True))  # type: ignore[arg-type]
    assert not ch.validated


def test_build_needs_a_clean_check(tmp_path: Path) -> None:
    store = RunStore(tmp_path / "runs")
    with pytest.raises(ctf.CtfError, match="no clean check"):
        ctf_run.build("r1", store, _plan(), FakeShell())  # type: ignore[arg-type]


def test_machines_lists_player_machines_only() -> None:
    class Ps(FakeShell):
        def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
            out = (
                "cve-2021-41773-aaaaaa\tpyre-ctf-cve-2021-41773-aaaaaa-play\t"
                "127.0.0.1:18080->80/tcp\tUp 2 minutes\n"
                "cve-2021-41773-bbbbbb\tpyre-ctf-cve-2021-41773-bbbbbb-check-vul\t"
                "127.0.0.1:18081->80/tcp\tUp 1 second\n"
            )
            return CommandResult(0, out, "")

    rows = ctf_run.machines(Ps())  # type: ignore[arg-type]
    assert [(m.id, m.port) for m in rows] == [("cve-2021-41773-aaaaaa", 18080)]


def test_player_ports_stay_in_their_range(tmp_path: Path) -> None:
    store, _ = _store_with_check(tmp_path)
    with pytest.raises(ctf.CtfError, match="port must be"):
        ctf_run.up(FakeShell(), store, _plan(), "cve-2021-41773-aaaaaa", 22)  # type: ignore[arg-type]


# ---------- tunnels from the web host ----------


class FakeProc:
    def __init__(self) -> None:
        self.alive = True

    def poll(self) -> int | None:
        return None if self.alive else 0

    def terminate(self) -> None:
        self.alive = False

    def wait(self, timeout: float | None = None) -> int:
        return 0


def test_tunnel_is_its_own_ssh_connection_on_loopback() -> None:
    argv = ssh_forward_command(18080, connection(LabConfig()))
    assert "-L" in argv and argv[argv.index("-L") + 1] == "127.0.0.1:18080:127.0.0.1:18080"
    assert "ControlMaster=no" in argv and "ControlPath=none" in argv  # not Lima's shared master
    assert "ExitOnForwardFailure=yes" in argv
    assert "ForwardAgent=no" in argv and argv[-1] == "lima-pyre-lab"


def test_tunnels_track_their_process() -> None:
    procs: list[FakeProc] = []

    def spawn(_argv: list[str]) -> FakeProc:
        procs.append(FakeProc())
        return procs[-1]

    t = Tunnels(spawn=spawn)  # type: ignore[arg-type]
    t.start("a", 18080)
    assert t.port("a") == 18080 and t.ports_in_use() == {18080}
    procs[0].alive = False  # ssh died
    assert t.port("a") is None
    t.start("b", 18081)
    t.stop_all()
    assert not procs[1].alive and t.port("b") is None


def test_clean_check_variable_is_what_the_flag_replaces() -> None:
    assert cc.CANARY_VAR in _built().variables
