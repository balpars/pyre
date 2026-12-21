"""Web interface: end-to-end flow (CVE → PoC selection → detonation → verdict), sample runs,
lab jobs, CSRF and origin checks, input validation, quoting of lab arguments,
SSE, Threat+ warning, safe import of a lab run.

The lab VM is not touched: `FakeLab` stands in for the ssh client, and a fake `runner` for
`limactl`. Context, plan and PoC search come from the real core, with recorded HTTP responses.
"""

from __future__ import annotations

import io
import json
import re
import shlex
import tarfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from pyre import pipeline
from pyre.ctf import Challenge
from pyre.errors import PyreError
from pyre.events import RunStarted, StageChanged, TelemetryObserved
from pyre.lab.doctor import CheckResult, CheckStatus, DoctorReport
from pyre.lab.isolation import IsoCheck, IsolationReport, IsoStatus
from pyre.lab.target import PlantedCanary, TargetHandle
from pyre.runstore import RunStore
from pyre.web import labclient
from pyre.web.app import create_app
from pyre.web.labclient import (
    BytesResult,
    CommandResult,
    HostSupport,
    LabVm,
    OnLine,
    host_support,
)
from pyre.web.labconn import LabConfig, LabSettings, check_destination, connection
from pyre.web.services import Local
from pyre.web.tunnels import Tunnels

RECORDINGS = Path(__file__).parent / "recordings" / "http"
BASE = "http://127.0.0.1"

HANDLE = TargetHandle(
    run_id="t20261116120000-cve-2021-41773-pat-abc123",
    cve_id="CVE-2021-41773",
    variant="patched",
    network="pyre-t1",
    subnet="10.89.3.0/24",
    gateway_ip="10.89.3.1",
    project="pyre-t1",
    container_id="deadbeef",
    ip="10.89.3.10",
    port=80,
    image="httpd:2.4.51",
    canaries=[PlantedCanary(name="etc", path="/etc/pyre-canary", token="tok")],
    ready_after_s=4.2,
)
DOCTOR = DoctorReport(
    lab=True,
    checks=[
        CheckResult(name="docker", status=CheckStatus.OK, detail="27.0", seconds=0.2),
        CheckResult(
            name="tetragon", status=CheckStatus.FAIL, detail="service missing", seconds=1.0
        ),
    ],
)


def _setup_lab_result():  # type: ignore[no-untyped-def]
    from pyre.lab.setup_lab import CaseResult, SetupLabResult, StressHit, StressResult
    from pyre.models import ExploitOutcome

    hit, miss = ExploitOutcome.HIT, ExploitOutcome.MISS
    return SetupLabResult(
        cve_id="CVE-2021-41773",
        product="apache:http_server",
        component="httpd 2.4.49 (Dockerfile:1)",
        requests=2,
        cases=[
            CaseResult(name="as_uploaded", title="Your setup, as uploaded", version="2.4.49",
                       image="httpd:2.4.49", config_files=["httpd.conf"], outcome=hit, run_id="r1"),
            CaseResult(name="mitigation", title="With the mitigation edit", version="2.4.49",
                       image="httpd:2.4.49", config_files=["httpd.conf"], edited=True,
                       outcome=miss, run_id="r2"),
        ],
        summary="Confirmed in the lab: your setup as uploaded is exploitable.",
        stress=StressResult(
            tried=20, reached=["verifier", "dots-nibble-encoded"], held=["verifier"],
            got_through=[StressHit(name="dots-nibble-encoded", source="mechanical",
                                   requests=[{"method": "GET", "path": "/icons/.%%32%65{canary}"}])],
        ),
    )  # fmt: skip


SETUP_LAB = _setup_lab_result()


def _sweep_result():  # type: ignore[no-untyped-def]
    from pyre.models import ExploitOutcome
    from pyre.sweep import Point, SweepFinding, SweepResult

    hit, miss = ExploitOutcome.HIT, ExploitOutcome.MISS
    pts = [
        Point(version="2.4.49", image="httpd:2.4.49", request="verifier", outcome=hit, advisory="affected"),
        Point(version="2.4.50", image="httpd:2.4.50", request="verifier", outcome=miss,
              advisory="related:CVE-2021-42013"),
    ]  # fmt: skip
    return SweepResult(
        cve_id="CVE-2021-41773",
        product="apache:http_server",
        ranges=["apache:http_server ==2.4.49"],
        versions=["2.4.49", "2.4.50"],
        requests=["verifier"],
        points=pts,
        findings=[
            SweepFinding(kind="known_related", version="2.4.50", request="verifier", detail="x")
        ],
        summary="The lab agrees with the advisories.",
    )


SWEEP = _sweep_result()


class FakeLab:
    """Stands in for `LabClient`: records calls, returns canned JSON."""

    def __init__(self, lab_store: RunStore) -> None:
        self.calls: list[list[str]] = []
        self.ls_rows: list[dict[str, str]] = []
        self.lab_store = lab_store  # stands in for the run store in the lab VM
        self.export_fails = False
        self.ctf_machines: list[dict[str, object]] = []
        self.stdin: list[str] = []

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult:
        args = list(args)
        self.calls.append(args)
        if stdin_text is not None:
            self.stdin.append(stdin_text)
        say = on_line or (lambda _line: None)
        if args[:1] == ["sweep"]:
            say("[1/2] httpd:2.4.49 · verifier (advisory: affected)")
            return CommandResult(0, SWEEP.model_dump_json(), "")
        if args[:1] == ["setup-lab"]:
            say("Your setup, as uploaded: building httpd:2.4.49")
            return CommandResult(0, SETUP_LAB.model_dump_json(), "")
        if args[:1] == ["doctor"]:
            say("checking lab")
            return CommandResult(1, DOCTOR.model_dump_json(), "")
        if args[:2] == ["target", "up"]:
            say("pulling image")
            say("waiting for readiness")
            return CommandResult(0, HANDLE.model_dump_json() + "\n", "")
        if args[:2] == ["target", "ls"]:
            return CommandResult(0, json.dumps(self.ls_rows), "")
        if args[:2] == ["target", "down"]:
            return CommandResult(0, "removed\n", "")
        if args[:1] == ["run"]:
            # A recorded sample instead of a real lab run; events stream to stderr.
            rec = pipeline.run("cve-2014-3120", mock=True, store=self.lab_store)
            for line in (
                (self.lab_store.run_dir(rec.run_id) / "events.jsonl").read_text().splitlines()
            ):
                say(line)
            say("plain lab log line")
            return CommandResult(0, rec.model_dump_json(), "")
        if args[:1] == ["clean-check"]:
            clean = self.lab_store.run_dir(args[1]) / "clean"
            clean.mkdir(parents=True, exist_ok=True)
            (clean / "check.json").write_text(CLEAN_CHECK.model_dump_json())
            (clean / "pyre-cve-2014-3120-abcd1234.yaml").write_text("id: x\n")
            say("clean check: validated")
            return CommandResult(0, CLEAN_CHECK.model_dump_json(), "")
        if args[:2] == ["ctf", "build"]:
            ch = _fake_challenge(self.lab_store, args[2])
            say(f"Challenge {ch.id}: validated.")
            return CommandResult(0, ch.model_dump_json(), "")
        if args[:2] == ["ctf", "ls"]:
            return CommandResult(0, json.dumps(self.ctf_machines), "")
        if args[:2] == ["ctf", "up"]:
            machine = {"id": args[2], "port": int(args[4]), "status": "up"}
            self.ctf_machines.append(machine)
            return CommandResult(0, json.dumps(machine), "")
        if args[:2] == ["ctf", "down"]:
            self.ctf_machines = [m for m in self.ctf_machines if m["id"] != args[2]]
            return CommandResult(0, f"down {args[2]}\n", "")
        if args[:2] == ["testbed", "check"]:
            say(f"ok: {args[2]} (vulnerable)")
            report = {"app_id": args[2], "variant": "vulnerable", "run_id": "t1", "ok": True}
            return CommandResult(0, json.dumps([report]), "")
        if args[:2] == ["testbed", "run"]:
            # A recorded sample stands in for a testbed run in the lab.
            rec = pipeline.run("cve-2014-3120", mock=True, store=self.lab_store)
            say(f"ok: {args[2]} × {args[3]} (vulnerable) → LEGIT")
            good = {
                "app_id": "tb-flask-debian",
                "scenario_id": "legit-read",
                "variant": "vulnerable",
                "run_id": rec.run_id,
                "ok": True,
                "verdict": "LEGIT",
            }
            bad = {
                **good,
                "scenario_id": "inert",
                "run_id": "never-exported",
                "ok": False,
                "verdict": "LEGIT",
                "problems": ["verdict: expected INERT, got LEGIT"],
                "error": "RuntimeError: boom",
            }
            return CommandResult(1, json.dumps([good, bad]), "")
        return CommandResult(2, "", "unknown command")

    def run_bytes(self, args: Sequence[str], *, timeout: float) -> BytesResult:
        args = list(args)
        self.calls.append(args)
        if args[:1] == ["export-run"] and not self.export_fails:
            return BytesResult(0, _tar_of(self.lab_store.run_dir(args[1]), args[1]), "")
        return BytesResult(1, b"", "export failed")


def _tar_of(path: Path, arcname: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        tar.add(path, arcname=arcname)
    return buf.getvalue()


class _FakeSsh:
    """An ssh port forward that never touches the network."""

    def __init__(self, argv: list[str]) -> None:
        self.argv = argv
        self.alive = True

    def poll(self) -> int | None:
        return None if self.alive else 0

    def terminate(self) -> None:
        self.alive = False

    def wait(self, timeout: float | None = None) -> int:
        return 0


SSH_FORWARDS: list[_FakeSsh] = []


def _fake_ssh(argv: list[str]) -> _FakeSsh:
    SSH_FORWARDS.append(_FakeSsh(argv))
    return SSH_FORWARDS[-1]


def _fake_challenge(store: RunStore, run_id: str) -> Challenge:
    """What `pyre ctf build` leaves in the lab: a proven challenge package under the run."""
    from test_clean_check import _built

    from pyre.ctf import SolveRun, make_challenge, solve_script
    from pyre.lab import ctf_run

    ch = make_challenge(
        _built(), service="apache", image="vulhub/httpd:2.4.49", patched_image="httpd:2.4.51",
        port=80,
    )  # fmt: skip
    ch = ch.model_copy(
        update={
            "validation": [
                SolveRun(variant="vulnerable", flag_found=True),
                SolveRun(variant="patched", flag_found=False),
            ]
        }
    )
    pkg = ctf_run.challenge_dir(store, run_id, ch.id)
    (pkg / "solve").mkdir(parents=True)
    (pkg / "solve" / "solve.py").write_text(solve_script(ch))
    (pkg / "solve" / "WRITEUP.md").write_text("# writeup\n")
    (pkg / "flag.txt").write_text(ch.flag + "\n")
    (pkg / "docker-compose.yml").write_text("services: {}\n")
    ctf_run.save(ch, pkg)
    return ch


class FakeLimactl:
    """Stands in for `limactl`: VM status and start."""

    def __init__(self, status: str = "Running") -> None:
        self.status = status
        self.fail_bootstrap = False
        self.calls: list[list[str]] = []

    def __call__(
        self, argv: Sequence[str], *, timeout: float, on_line: OnLine | None = None, **_kw: object
    ) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["limactl", "list"]:
            if self.status == "missing":
                return CommandResult(0, "", "")
            return CommandResult(0, json.dumps({"name": "pyre-lab", "status": self.status}), "")
        if argv[:2] == ["limactl", "start"]:
            if on_line:
                on_line("booting")
            self.status = "Running"
            return CommandResult(0, "", "")
        if argv[:2] == ["limactl", "create"]:
            self.status = "Stopped"
            return CommandResult(0, "", "")
        if argv[:2] == ["limactl", "delete"]:
            self.status = "missing"
            return CommandResult(0, "", "")
        if argv[:2] == ["limactl", "shell"]:
            if self.fail_bootstrap:
                return CommandResult(1, "", "apt-get: network unreachable")
            return CommandResult(0, "[bootstrap] done\n", "")
        if argv[:1] == ["bash"]:
            return CommandResult(0, "synced\n", "")
        return CommandResult(2, "", "unknown")


@pytest.fixture
def runs_dir(tmp_path: Path) -> Path:
    return tmp_path / "runs"


@pytest.fixture
def fake(tmp_path: Path) -> FakeLab:
    return FakeLab(RunStore(tmp_path / "lab-runs"))


@pytest.fixture
def limactl() -> FakeLimactl:
    return FakeLimactl()


@pytest.fixture
def client(
    fake: FakeLab,
    limactl: FakeLimactl,
    runs_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    monkeypatch.setenv("PYRE_HTTP_RECORDINGS", str(RECORDINGS))
    monkeypatch.setenv("PYRE_CACHE_DIR", str(tmp_path / "cache"))
    vm = LabVm(runner=limactl, repo_root=tmp_path, cache_s=0)
    app = create_app(fake, runs_dir=runs_dir, vm=vm, tunnels=Tunnels(spawn=_fake_ssh))
    with TestClient(app, base_url=BASE) as c:
        c.get("/lab")  # get the CSRF cookie
        fake.calls.clear()
        limactl.calls.clear()
        yield c


def _csrf(c: TestClient) -> str:
    token = c.cookies.get("pyre_csrf")
    assert token
    return token


def _post(c: TestClient, path: str, data: dict[str, object] | None = None) -> str:
    """POST, expect 303, return the Location."""
    res = c.post(path, data={"csrf": _csrf(c), **(data or {})}, follow_redirects=False)
    assert res.status_code == 303, res.text
    return str(res.headers["location"])


def _job_id(location: str) -> str:
    m = re.fullmatch(r"/jobs/([0-9a-f]{16})", location)
    assert m, location
    return m.group(1)


def _wait(c: TestClient, location: str):  # type: ignore[no-untyped-def]
    job = c.app.state.jobs.wait(_job_id(location))  # type: ignore[attr-defined]
    assert job is not None
    return job


def _sample(c: TestClient, name: str) -> str:
    loc = _post(c, f"/samples/{name}")
    assert loc.startswith("/runs/")
    return loc.removeprefix("/runs/")


# --------------------------------------------------------------------------- pages


@pytest.mark.parametrize(
    "path", ["/", "/runs", "/lab", "/jobs", "/cve/CVE-2021-41773", "/cve/CVE-2021-41773/pocs"]
)
def test_pages_render(client: TestClient, path: str) -> None:
    res = client.get(path)
    assert res.status_code == 200, res.text
    assert "PYRE" in res.text
    assert 'lang="en"' in res.text
    csp = res.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
    assert "access-control-allow-origin" not in res.headers


def test_no_inline_styles_or_scripts(client: TestClient) -> None:
    """CSP allows no inline style or script; templates must not use them either."""
    _sample(client, "cve-2021-44228")
    for path in ("/", "/runs", "/lab", "/cve/CVE-2021-41773"):
        text = client.get(path).text
        assert 'style="' not in text
        assert text.count("<script") == 1 and '<script src="/static/app.js" defer></script>' in text


def test_home_lists_samples_and_lab_ready_cves(client: TestClient) -> None:
    text = client.get("/").text
    for verdict in ("LEGIT", "INERT", "MALICIOUS", "TROJANIZED"):
        assert verdict in text
    assert 'action="/samples/cve-2021-44228"' in text
    assert 'href="/cve/CVE-2021-41773"' in text  # CVE with a target in the catalog
    assert "Lab VM running" in text


def test_analyze_redirects_to_canonical_workspace(client: TestClient) -> None:
    res = client.get("/analyze", params={"cve": " cve-2021-41773 "}, follow_redirects=False)
    assert res.status_code == 303
    assert res.headers["location"] == "/cve/CVE-2021-41773"
    res = client.get("/cve/cve-2021-41773", follow_redirects=False)
    assert res.headers["location"] == "/cve/CVE-2021-41773"
    assert (
        client.get("/cve", params={"id": "CVE-2021-41773"}, follow_redirects=False).headers[
            "location"
        ]
        == "/cve/CVE-2021-41773"
    )
    assert client.get("/targets", follow_redirects=False).headers["location"] == "/lab#targets"


def test_unknown_page_is_styled_404(client: TestClient) -> None:
    res = client.get("/nope")
    assert res.status_code == 404
    assert "Not found" in res.text and "PYRE" in res.text


# --------------------------------------------------------------------------- CVE workspace


def test_cve_workspace_shows_context_plan_and_locked_steps(client: TestClient) -> None:
    text = client.get("/cve/CVE-2021-41773").text
    assert "CVE-2021-42013" in text  # related CVE (incomplete fix)
    assert "incomplete fix" in text
    assert "vulhub/httpd:2.4.49" in text  # vulnerable
    assert "httpd:2.4.51" in text  # patched (incomplete fix taken into account)
    assert "A verifier is defined" in text  # verifier step unlocked (2026-11-30)
    assert "Downloading PoC code is turned off" in text  # locked step
    assert 'action="/cve/CVE-2021-41773/detonate"' in text
    assert 'action="/targets/up"' in text
    assert text.count('class="step ') == 8


def test_cve_workspace_unresolved_plan(client: TestClient) -> None:
    text = client.get("/cve/CVE-2021-44228").text
    assert "unresolved" in text
    assert "library" in text


def test_detonate_disabled_when_vm_stopped(
    client: TestClient, limactl: FakeLimactl, fake: FakeLab
) -> None:
    limactl.status = "Stopped"
    text = client.get("/cve/CVE-2021-41773").text
    assert "Start the lab VM first" in text
    assert "Lab VM stopped" in text
    res = client.post("/cve/CVE-2021-41773/detonate", data={"csrf": _csrf(client)})
    assert res.status_code == 409
    assert "not running" in res.text
    assert fake.calls == []


# --------------------------------------------------------------------------- end-to-end detonation


def test_detonation_streams_imports_and_links_to_verdict(
    client: TestClient, fake: FakeLab, runs_dir: Path
) -> None:
    loc = _post(client, "/cve/CVE-2021-41773/detonate")
    job_id = _job_id(loc)
    page = client.get(loc).text
    assert 'data-kind="detonate"' in page and "Lifecycle" in page
    # The live verdict reveal reads its one-line meaning from the page, one per corner.
    assert '<i data-v="TROJANIZED">Works, and attacks whoever runs it</i>' in page
    assert all(f'data-v="{v}"' in page for v in ("LEGIT", "INERT", "MALICIOUS", "INCONCLUSIVE"))

    with client.stream("GET", f"/jobs/{job_id}/events") as stream:
        body = "".join(stream.iter_text())
    data = [json.loads(ln[6:]) for ln in body.splitlines() if ln.startswith("data: ")]
    lines = [d for d in data if isinstance(d, str)]
    kinds = [json.loads(s)["type"] for s in lines if s.startswith("{")]
    assert kinds[0] == "run_started" and "stage_changed" in kinds and "telemetry" in kinds
    assert "verdict_ready" in kinds
    assert "plain lab log line" in lines
    done = data[-1]
    assert done["status"] == "done" and done["link"].startswith("/runs/")

    assert fake.calls[0] == ["run", "CVE-2021-41773", "--null-poc", "--json", "--events"]
    run_id = done["link"].removeprefix("/runs/")
    assert fake.calls[1] == ["export-run", run_id]
    assert (runs_dir / run_id / "run.json").is_file()
    assert (runs_dir / run_id / "observation.json").is_file()
    run_page = client.get(done["link"])
    assert run_page.status_code == 200
    assert "LEGIT" in run_page.text


def test_detonation_export_failure_is_reported(client: TestClient, fake: FakeLab) -> None:
    fake.export_fails = True
    job = _wait(client, _post(client, "/cve/CVE-2021-41773/detonate"))
    assert job.status == "failed"
    assert job.error and "Could not copy the run" in job.error
    assert job.link is None


def test_detonation_with_stale_lab_code_hints_sync(client: TestClient, fake: FakeLab) -> None:
    def stale(
        args: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult:
        return CommandResult(2, "", "Error: No such option: --events")

    fake.run = stale  # type: ignore[method-assign]
    job = _wait(client, _post(client, "/cve/CVE-2021-41773/detonate"))
    assert job.status == "failed"
    assert "Sync code to lab" in (job.error or "")


# --------------------------------------------------------------------------- PoC selection


def test_poc_page_lists_candidates_without_code(client: TestClient) -> None:
    text = client.get("/cve/CVE-2021-41773/pocs").text
    assert "no code is downloaded" in text
    assert 'name="ids"' in text
    assert "Fetching needs your approval" in text


def test_vulners_is_connected_on_the_poc_page(client: TestClient) -> None:
    from pyre import vulners

    page = client.get("/cve/CVE-2021-41773/pocs").text
    assert "Vulners · not connected" in page and "Connect Vulners" in page

    key = "TESTKEY0123456789ABCDEF"
    path = "/cve/CVE-2021-41773/pocs/vulners"
    assert client.post(path, data={"key": key}).status_code == 403  # no CSRF token
    assert _post(client, path, {"action": "connect", "key": key}).endswith("/pocs#sources")
    assert vulners.load_key() == key

    # No recording for Vulners here, so the source shows its error and the others still work.
    page = client.get("/cve/CVE-2021-41773/pocs").text
    assert "Vulners · error" in page and "Disconnect Vulners" in page and 'name="ids"' in page
    assert key not in page

    _post(client, path, {"action": "disconnect"})
    assert vulners.load_key() is None


def test_a_malformed_vulners_key_is_not_repeated_on_the_page(client: TestClient) -> None:
    res = client.post(
        "/cve/CVE-2021-41773/pocs/vulners", data={"csrf": _csrf(client), "key": "not a key!!"}
    )
    assert res.status_code == 400
    assert "API keys tab" in res.text and "not a key!!" not in res.text


def test_poc_manual_selection_saved_and_shown(client: TestClient) -> None:
    page = client.get("/cve/CVE-2021-41773/pocs").text
    ids = re.findall(r'name="ids" value="([^"]+)"', page)[:2]
    assert len(ids) == 2
    res = client.post(
        "/cve/CVE-2021-41773/pocs/select",
        data={"csrf": _csrf(client), "mode": "manual", "ids": ids},
        follow_redirects=False,
    )
    assert res.status_code == 303 and res.headers["location"] == "/cve/CVE-2021-41773#pocs"
    work = client.get("/cve/CVE-2021-41773").text
    assert "2 selected" in work
    for i in ids:
        assert i in work


def test_poc_auto_selection(client: TestClient) -> None:
    loc = _post(client, "/cve/CVE-2021-41773/pocs/select", {"mode": "auto", "max": "3"})
    assert loc.endswith("#pocs")
    assert "3 selected" in client.get("/cve/CVE-2021-41773").text


@pytest.mark.parametrize(
    "data",
    [
        {"mode": "manual", "ids": ["gh:evil/not-a-candidate"]},
        {"mode": "auto", "max": "0"},
        {"mode": "auto", "max": "x"},
        {"mode": "auto", "lang": "Brainfuck"},
        {"mode": "rm -rf"},
    ],
)
def test_poc_selection_rejects_bad_input(client: TestClient, data: dict[str, object]) -> None:
    res = client.post("/cve/CVE-2021-41773/pocs/select", data={"csrf": _csrf(client), **data})
    assert res.status_code == 400


# --------------------------------------------------------------------------- samples and runs


def test_threat_banner_and_quadrant_on_hostile_run(client: TestClient) -> None:
    hostile = _sample(client, "cve-2020-00002")
    legit = _sample(client, "cve-2014-3120")
    trojan = _sample(client, "cve-2021-44228")

    page = client.get(f"/runs/{hostile}").text
    assert 'class="threat-banner"' in page
    assert "Works could not be measured, but do not run it" in page
    assert "Evidence" in page
    # Works not measured + Threat+ → two corners possible, neither is the verdict.
    assert "cell c-TROJANIZED maybe" in page and "cell c-MALICIOUS maybe" in page

    page = client.get(f"/runs/{trojan}").text
    assert "cell c-TROJANIZED hit" in page
    assert "cell c-LEGIT off" in page

    assert 'class="threat-banner"' not in client.get(f"/runs/{legit}").text

    listing = client.get("/runs").text
    assert hostile in listing and legit in listing
    assert "tag-threat" in listing
    filtered = client.get("/runs", params={"verdict": "LEGIT"}).text
    assert legit in filtered and hostile not in filtered


def test_sub_decisions_shown_without_changing_the_verdict(
    client: TestClient, runs_dir: Path
) -> None:
    rid = _sample(client, "cve-2014-3120")  # LEGIT
    assert 'id="sub-decisions"' not in client.get(f"/runs/{rid}").text

    # The target reaches a public OOB service: still LEGIT, plus a sub-decision.
    obs_path = runs_dir / rid / "observation.json"
    obs = json.loads(obs_path.read_text())
    obs["events"] += [
        {"role": "researcher", "kind": "connect", "dst": "oast.fun:443"},  # its own session
        {"role": "target", "kind": "dns_query", "data": "c9x2k.oast.fun"},
    ]
    obs_path.write_text(json.dumps(obs))
    replay = client.get(f"/runs/{rid}/replay").text
    assert 'id="sub-decisions"' in replay and "Public OOB service" in replay
    assert "The verdict is unchanged." in replay
    assert 'class="threat-banner"' not in replay

    run_path = runs_dir / rid / "run.json"
    rec = json.loads(run_path.read_text())
    rec["verdict_report"]["sub_decisions"] = ["public_oob"]
    run_path.write_text(json.dumps(rec))
    assert "Public OOB service" in client.get("/runs").text


def test_replay_reports_unchanged_verdict(client: TestClient) -> None:
    rid = _sample(client, "cve-2023-99991")
    text = client.get(f"/runs/{rid}/replay").text
    assert "Replay:" in text and "The verdict is unchanged." in text


def test_unknown_sample_and_verdict_rejected(client: TestClient) -> None:
    res = client.post("/samples/cve-1999-0001", data={"csrf": _csrf(client)})
    assert res.status_code == 400
    assert client.get("/runs", params={"verdict": "EVIL"}).status_code == 400


def test_raw_artifacts_download_only_listed_files(client: TestClient, runs_dir: Path) -> None:
    rid = _sample(client, "cve-2014-3120")
    raw = runs_dir / rid / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    (raw / "target.pcap").write_bytes(b"\xd4\xc3\xb2\xa1pcap")
    (runs_dir / rid / "secret.txt").write_text("not an artifact")
    assert "target.pcap" in client.get(f"/runs/{rid}").text
    res = client.get(f"/runs/{rid}/raw/target.pcap")
    assert res.status_code == 200
    assert res.content == b"\xd4\xc3\xb2\xa1pcap"
    assert "attachment" in res.headers["content-disposition"]
    assert client.get(f"/runs/{rid}/raw/..%2Fsecret.txt").status_code in (400, 404)
    assert client.get(f"/runs/{rid}/raw/run.json").status_code == 400


# --------------------------------------------------------------------------- lab


def test_lab_check_job_shows_grid(client: TestClient, fake: FakeLab) -> None:
    job = _wait(client, _post(client, "/lab/doctor"))
    assert job.link == "/lab"
    assert fake.calls == [["doctor", "--json"]]
    text = client.get("/lab").text
    assert "tetragon" in text and "service missing" in text
    assert "Lab not ready" in text
    assert "Lab check failing · 1/2" in text


def test_vm_start_job(client: TestClient, limactl: FakeLimactl) -> None:
    limactl.status = "Stopped"
    assert 'action="/lab/vm/start"' in client.get("/lab").text
    job = _wait(client, _post(client, "/lab/vm/start"))
    assert job.status == "done"
    assert ["limactl", "start", "--tty=false", "pyre-lab"] in limactl.calls
    assert "Lab VM running" in client.get("/lab").text


def test_lab_sync_needs_source_checkout(
    client: TestClient, tmp_path: Path, limactl: FakeLimactl
) -> None:
    assert "Only available when running from a source checkout" in client.get("/lab").text
    job = _wait(client, _post(client, "/lab/sync"))
    assert job.status == "failed"
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab" / "sync.sh").write_text("#!/bin/sh\n")
    job = _wait(client, _post(client, "/lab/sync"))
    assert job.status == "done"
    assert any(a[:3] == ["bash", str(tmp_path / "lab" / "sync.sh"), "lima-pyre-lab"] for a in limactl.calls)


@pytest.mark.parametrize(
    ("stdout", "stderr", "code", "status"),
    [
        ('{"name":"pyre-lab","status":"Running"}\n', "", 0, "Running"),
        (
            '{"name":"other","status":"Running"}\n{"name":"pyre-lab","status":"Stopped"}\n',
            "",
            0,
            "Stopped",
        ),
        ("", "", 0, "missing"),
        ("", 'instance "pyre-lab" not found', 1, "missing"),
        ("", "limactl: boom", 1, "unknown"),
    ],
)
def test_vm_status_parsing(stdout: str, stderr: str, code: int, status: str) -> None:
    def runner(
        argv: Sequence[str], *, timeout: float, on_line: OnLine | None = None
    ) -> CommandResult:
        return CommandResult(code, stdout, stderr)

    assert LabVm(runner=runner, cache_s=0).status().status == status


def test_vm_status_without_limactl() -> None:
    def runner(
        argv: Sequence[str], *, timeout: float, on_line: OnLine | None = None
    ) -> CommandResult:
        return CommandResult(127, "", "not installed")

    st = LabVm(runner=runner, cache_s=0).status()
    assert st.status == "no-lima" and "limactl" in st.detail
    assert st.needs_setup and st.text == "Lima not installed"


# --------------------------------------------------------------------------- lab connection and isolation


class FakeSsh:
    """Stands in for `ssh <lab> true` (reachability) and `lab/sync.sh` on a lab over ssh."""

    def __init__(self, up: bool = True) -> None:
        self.up = up
        self.calls: list[list[str]] = []

    def __call__(
        self, argv: Sequence[str], *, timeout: float, on_line: OnLine | None = None, **_kw: object
    ) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        if argv[:1] == ["ssh"]:
            if self.up:
                return CommandResult(0, "", "")
            return CommandResult(255, "", "ssh: connect to host lab.test port 22: No route to host")
        if argv[:1] == ["bash"]:
            return CommandResult(0, "synced\n", "")
        return CommandResult(2, "", "unknown")


def _remote_client(
    fake: FakeLab, runs_dir: Path, tmp_path: Path, ssh: FakeSsh
) -> TestClient:
    settings = LabSettings(
        LabConfig(kind="ssh", host="pyre@lab.test", port=2222), path=tmp_path / "lab.yaml"
    )
    vm = LabVm(runner=ssh, repo_root=tmp_path, cache_s=0, settings=settings)
    return TestClient(create_app(fake, runs_dir=runs_dir, vm=vm), base_url=BASE)


def test_destination_and_connection() -> None:
    for bad in ("-oProxyCommand=touch /x", "a b", "user@", "host;id", "$(id)", ""):
        with pytest.raises(labclient.InputError):
            check_destination(bad)
    assert check_destination(" pyre@192.168.56.10 ") == "pyre@192.168.56.10"
    assert check_destination("fe80::1") == "fe80::1"
    conn = connection(LabConfig(kind="ssh", host="lab-alias", port=2222))
    argv = labclient.build_ssh_command(["doctor", "--json"], conn)
    assert argv[argv.index("-p") + 1] == "2222" and "StrictHostKeyChecking=accept-new" in argv
    assert argv[-2] == "lab-alias" and argv[-1].endswith("pyre doctor --json")
    assert "sudo -n" in argv[-1]  # never waits for a password
    assert conn.sync_args()[0] == "lab-alias" and "ForwardAgent=no" in conn.sync_args()
    lima = connection(LabConfig()).sync_args()
    assert lima[0] == "lima-pyre-lab" and "-F" in lima  # always explicit, never a guess


def test_remote_lab_status_and_setup(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    ssh = FakeSsh(up=False)
    with _remote_client(fake, runs_dir, tmp_path, ssh) as c:
        text = c.get("/lab").text
        assert "Lab host unreachable" in text and "No route to host" in text
        assert "Set up your lab host" in text
        assert "ssh -p 2222 pyre@lab.test" in text and "lab/bootstrap.sh" in text
        assert 'action="/lab/vm/start"' not in text  # PYRE does not start your machine
        assert "limactl" not in text
        assert ssh.calls[0][:1] == ["ssh"] and ssh.calls[0][-2:] == ["pyre@lab.test", "true"]
        ssh.up = True
        text = c.get("/lab").text
        assert "Lab reachable · not checked" in text and "Set up your lab host" not in text
        job = _wait(c, _post(c, "/lab/sync"))
        assert job.status == "failed"  # no lab/sync.sh in this tmp repo root
        (tmp_path / "lab").mkdir()
        (tmp_path / "lab" / "sync.sh").write_text("#!/bin/sh\n")
        job = _wait(c, _post(c, "/lab/sync"))
        sync = ssh.calls[-1]
        assert sync[:2] == ["bash", str(tmp_path / "lab" / "sync.sh")]
        assert sync[2] == "pyre@lab.test" and "2222" in sync


def test_lab_connection_form_saves_and_forgets_old_checks(
    client: TestClient, fake: FakeLab, tmp_path: Path
) -> None:
    _wait(client, _post(client, "/lab/doctor"))
    assert "Lab check failing" in client.get("/lab").text
    loc = _post(client, "/lab/connection", {"kind": "ssh", "host": "pyre@lab.test", "port": "2222"})
    assert loc == "/lab#connection"
    saved = (tmp_path / "lab.yaml").read_text()
    assert "kind: ssh" in saved and "host: pyre@lab.test" in saved and "port: 2222" in saved
    text = client.get("/lab").text
    assert "ssh pyre@lab.test" in text and "Lab check failing" not in text  # the old lab's check
    res = client.post(
        "/lab/connection",
        data={"csrf": _csrf(client), "kind": "ssh", "host": "-oProxyCommand=id"},
        follow_redirects=False,
    )
    assert res.status_code == 400 and "not an ssh destination" in res.text
    _post(client, "/lab/connection", {"kind": "lima"})
    assert "kind: lima" in (tmp_path / "lab.yaml").read_text()
    assert "Lima VM pyre-lab on this machine" in client.get("/lab").text


def test_isolation_warning_on_every_page(
    client: TestClient, fake: FakeLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = IsolationReport(
        checks=[
            IsoCheck(name="virtualization", status=IsoStatus.OK, detail="Virtual machine (kvm)"),
            IsoCheck(
                name="host_shares",
                status=IsoStatus.BAD,
                detail="Folders from another machine are mounted writable: /Users/alice (virtiofs).",
                fix="Remove the shared folders.",
            ),
            IsoCheck(name="secrets", status=IsoStatus.WARN, detail="Real credentials are stored on the lab."),
        ]
    )
    monkeypatch.setitem(globals(), "DOCTOR", DOCTOR.model_copy(update={"isolation": report}))
    assert "iso-banner" not in client.get("/").text  # no lab check yet, nothing to warn about
    _wait(client, _post(client, "/lab/doctor"))
    home = client.get("/").text
    assert "This lab is not isolated." in home and "/Users/alice (virtiofs)" in home
    assert "(1 more)" in home and 'href="/lab#isolation"' in home
    assert "This lab is not isolated." in client.get("/runs").text
    lab = client.get("/lab").text
    assert "iso-banner" not in lab  # the Lab page shows the full list instead
    assert "not isolated" in lab and "Remove the shared folders." in lab
    assert "lab_kind" in lab  # what the web adds: a Lima VM from PYRE's template


def test_isolation_weak_spots_only_warn(
    client: TestClient, fake: FakeLab, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = IsolationReport(
        checks=[IsoCheck(name="virtualization", status=IsoStatus.WARN, detail="The lab runs on bare metal.")]
    )
    monkeypatch.setitem(globals(), "DOCTOR", DOCTOR.model_copy(update={"isolation": report}))
    _wait(client, _post(client, "/lab/doctor"))
    home = client.get("/").text
    assert "The lab&#39;s isolation has weak spots." in home and "bare metal" in home
    assert "not isolated" not in home


# --------------------------------------------------------------------------- create, install, reset


def _source_tree(root: Path) -> None:
    """What setting up a lab needs from the checkout: sync.sh and the Lima templates."""
    (root / "lab" / "lima").mkdir(parents=True)
    (root / "lab" / "sync.sh").write_text("#!/bin/sh\n")
    for name in ("pyre-lab-mac.yaml", "pyre-lab-linux.yaml"):
        (root / "lab" / "lima" / name).write_text("mounts: []\n")


def _linux_vm(limactl: FakeLimactl, root: Path) -> LabVm:
    return LabVm(runner=limactl, repo_root=root, cache_s=0, host=host_support("Linux", "x86_64"))


def test_create_lab_from_nothing(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    _source_tree(tmp_path)
    limactl = FakeLimactl("missing")
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=_linux_vm(limactl, tmp_path)), base_url=BASE) as c:
        c.get("/lab")
        text = c.get("/lab").text
        assert 'action="/lab/create"' in text and "Create lab" in text
        assert 'href="/lab#setup"' in c.get("/").text
        limactl.calls.clear()
        job = _wait(c, _post(c, "/lab/create"))
        assert job.status == "done", job.error
        steps = [a for a in limactl.calls if a[:2] != ["limactl", "list"]]
        template = str(tmp_path / "lab/lima/pyre-lab-linux.yaml")
        assert steps[0] == ["limactl", "create", "--tty=false", "--name", "pyre-lab", template]
        assert steps[1] == ["limactl", "start", "--tty=false", "pyre-lab"]
        assert steps[2][:3] == ["bash", str(tmp_path / "lab/sync.sh"), "lima-pyre-lab"]
        assert steps[3][:4] == ["limactl", "shell", "pyre-lab", "--"]
        assert steps[3][-1] == "cd ~/pyre && sudo -n bash lab/bootstrap.sh"
        assert any("Step 4 of 4" in line for line in job.lines)
        assert job.link and job.link.startswith("/jobs/")  # on to the lab check
        doctor = _wait(c, job.link)
        assert doctor.kind == "doctor" and ["doctor", "--json"] in fake.calls
        text = c.get("/lab").text
        assert 'action="/lab/create"' not in text and 'action="/lab/reset"' in text


def test_create_lab_stops_at_the_failing_step(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    _source_tree(tmp_path)
    limactl = FakeLimactl("Stopped")  # VM exists: no create step
    limactl.fail_bootstrap = True
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=_linux_vm(limactl, tmp_path)), base_url=BASE) as c:
        c.get("/lab")
        job = _wait(c, _post(c, "/lab/create"))
        assert job.status == "failed" and job.link == "/lab"
        assert "Step 3 (Install Docker" in (job.error or "") and "network unreachable" in (job.error or "")
        assert not any(a[:2] == ["limactl", "create"] for a in limactl.calls)
        assert fake.calls == []  # no lab check after a failed setup


def test_reset_lab_deletes_and_creates_again(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    _source_tree(tmp_path)
    limactl = FakeLimactl("Running")
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=_linux_vm(limactl, tmp_path)), base_url=BASE) as c:
        c.get("/lab")
        assert "Delete the lab VM and create it again?" in c.get("/lab").text
        limactl.calls.clear()
        job = _wait(c, _post(c, "/lab/reset"))
        assert job.status == "done", job.error
        steps = [a[:2] for a in limactl.calls if a[:2] != ["limactl", "list"]]
        assert steps[:4] == [
            ["limactl", "delete"], ["limactl", "create"], ["limactl", "start"], ["bash", str(tmp_path / "lab/sync.sh")],
        ]


def test_create_lab_from_the_prebuilt_image(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    """With an image listed for this architecture, the VM starts from it and the stock image is the
    fallback; the bootstrap step only checks what the image already has."""
    _source_tree(tmp_path)
    (tmp_path / "lab/lima/pyre-lab-linux.yaml").write_text(
        "images:\n  - location: https://cloud-images.example/ubuntu-amd64.img\n    arch: x86_64\n"
    )
    (tmp_path / "lab/image").mkdir()
    (tmp_path / "lab/image/images.yaml").write_text(
        "images:\n  amd64:\n    url: https://example.test/pyre-lab-amd64.qcow2\n"
        f"    sha256: {'a' * 64}\n    size: 2600000000\n"
    )
    seen: list[str] = []

    class Recording(FakeLimactl):
        def __call__(self, argv: Sequence[str], **kw: Any) -> CommandResult:
            if list(argv[:2]) == ["limactl", "create"]:
                seen.append(Path(argv[-1]).read_text())
            return super().__call__(argv, **kw)

    limactl = Recording("missing")
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=_linux_vm(limactl, tmp_path)), base_url=BASE) as c:
        c.get("/lab")
        job = _wait(c, _post(c, "/lab/create"))
        assert job.status == "done", job.error
    created = next(a for a in limactl.calls if a[:2] == ["limactl", "create"])
    assert not Path(created[-1]).exists()  # the written template is removed afterwards
    images = yaml.safe_load(seen[0])["images"]
    assert images[0] == {
        "location": "https://example.test/pyre-lab-amd64.qcow2",
        "arch": "x86_64",
        "digest": "sha256:" + "a" * 64,
    }
    assert images[1]["location"] == "https://cloud-images.example/ubuntu-amd64.img"  # the fallback
    assert any("prebuilt lab image (2.6 GB" in line for line in job.lines)
    assert any("Check the lab software" in line for line in job.lines)


def test_no_lima_shows_how_to_install_it(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    _source_tree(tmp_path)
    text = _lab_with(host_support("Darwin", "arm64"), "no-lima", fake, runs_dir, tmp_path)
    assert "Install Lima 2.x" in text and "brew install lima" in text
    assert 'action="/lab/create"' not in text


def test_install_on_your_own_host(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    _source_tree(tmp_path)
    ssh = FakeSsh(up=True)
    with _remote_client(fake, runs_dir, tmp_path, ssh) as c:
        c.get("/lab")
        _wait(c, _post(c, "/lab/doctor"))
        fake.calls.clear()
        # the lab check failed on a fresh host: the setup card offers the install
        assert 'action="/lab/install"' in c.get("/lab").text
        assert 'action="/lab/reset"' not in c.get("/lab").text  # PYRE never deletes your host
        job = _wait(c, _post(c, "/lab/install"))
        assert job.status == "done", job.error
        sync, boot = [a for a in ssh.calls if a[-1] != "true"][-2:]
        assert sync[:3] == ["bash", str(tmp_path / "lab/sync.sh"), "pyre@lab.test"]
        assert boot[0] == "ssh" and boot[-2] == "pyre@lab.test"
        assert boot[-1] == "cd ~/pyre && sudo -n bash lab/bootstrap.sh"
        assert "ForwardAgent=no" in boot
        _wait(c, job.link)
        assert ["doctor", "--json"] in fake.calls


def test_setup_waits_for_running_jobs(client: TestClient) -> None:
    import threading

    gate = threading.Event()
    jobs = client.app.state.jobs  # type: ignore[attr-defined]
    jobs.start("sweep", "busy", lambda io: (gate.wait(5), CommandResult(0, "", ""))[1])
    try:
        res = client.post("/lab/reset", data={"csrf": _csrf(client)}, follow_redirects=False)
        assert res.status_code == 409 and "Another job is running" in res.text
    finally:
        gate.set()


# --------------------------------------------------------------------------- host support


@pytest.mark.parametrize(
    ("system", "machine", "template"),
    [
        ("Darwin", "arm64", "lab/lima/pyre-lab-mac.yaml"),
        ("Linux", "x86_64", "lab/lima/pyre-lab-linux.yaml"),
        ("Linux", "AMD64", "lab/lima/pyre-lab-linux.yaml"),
        ("Linux", "aarch64", None),
        ("Darwin", "x86_64", None),
        ("Windows", "AMD64", None),
    ],
)
def test_host_support(system: str, machine: str, template: str | None) -> None:
    host = host_support(system, machine)
    assert host.template == template
    assert host.needs  # every host gets a reason or a list of requirements
    if template:
        assert (labclient.REPO_ROOT / template).is_file()


def _lab_with(host: HostSupport, status: str, fake: FakeLab, runs_dir: Path, root: Path) -> str:
    vm = LabVm(runner=FakeLimactl(status), repo_root=root, cache_s=0, host=host)
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=vm), base_url=BASE) as c:
        return c.get("/lab").text


def test_lab_setup_card_for_missing_vm(fake: FakeLab, runs_dir: Path) -> None:
    host = host_support("Linux", "x86_64")
    text = _lab_with(host, "missing", fake, runs_dir, labclient.REPO_ROOT)
    assert "Set up the lab" in text and "Linux (x86_64)" in text
    assert "limactl create --tty=false --name pyre-lab lab/lima/pyre-lab-linux.yaml" in text
    assert "/dev/kvm" in text
    assert "doesn't include it" not in text  # template is in this checkout
    assert "Lab not set up" in text


def test_lab_setup_card_without_template(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    text = _lab_with(host_support("Darwin", "arm64"), "missing", fake, runs_dir, tmp_path)
    assert "lab/lima/pyre-lab-mac.yaml" in text
    assert "this installation doesn" in text


def test_lab_setup_card_unsupported_host(fake: FakeLab, runs_dir: Path) -> None:
    text = _lab_with(
        host_support("Linux", "aarch64"), "missing", fake, runs_dir, labclient.REPO_ROOT
    )
    assert "can't run the lab yet" in text and "ARM Linux" in text
    assert "limactl create" not in text


def test_lab_setup_card_hidden_when_vm_exists(fake: FakeLab, runs_dir: Path) -> None:
    for status in ("Running", "Stopped"):
        text = _lab_with(
            host_support("Linux", "x86_64"), status, fake, runs_dir, labclient.REPO_ROOT
        )
        assert "Set up the lab" not in text


# --------------------------------------------------------------------------- CSRF and origin


def test_post_without_csrf_rejected(client: TestClient, fake: FakeLab) -> None:
    assert client.post("/lab/doctor", data={}).status_code == 403
    assert client.post("/lab/doctor", data={"csrf": "x" * 43}).status_code == 403
    assert client.post("/samples/cve-2014-3120", data={}).status_code == 403
    assert client.post("/cve/CVE-2021-41773/pocs/select", data={"mode": "auto"}).status_code == 403
    assert fake.calls == []


def test_post_without_cookie_rejected(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    vm = LabVm(runner=FakeLimactl(), repo_root=tmp_path, cache_s=0)
    with TestClient(create_app(fake, runs_dir=runs_dir, vm=vm), base_url=BASE) as c:
        res = c.post("/targets/down", data={"target_id": "t1", "csrf": "a" * 43})
    assert res.status_code == 403
    assert fake.calls == []


def test_csrf_header_accepted(client: TestClient) -> None:
    res = client.post(
        "/lab/doctor", headers={"X-CSRF-Token": _csrf(client)}, follow_redirects=False
    )
    assert res.status_code == 303


def test_cross_origin_post_rejected(client: TestClient, fake: FakeLab) -> None:
    res = client.post(
        "/cve/CVE-2021-41773/detonate",
        data={"csrf": _csrf(client)},
        headers={"Origin": "http://evil.example"},
    )
    assert res.status_code == 403
    assert fake.calls == []


def test_a_real_browser_post_passes_the_origin_check(client: TestClient) -> None:
    """Chromium sends `Origin: null` on our own form POSTs under `no-referrer`; keep same-origin."""
    page = client.get("/lab")
    assert page.headers["Referrer-Policy"] == "same-origin"
    res = client.post(
        "/lab/doctor",
        data={"csrf": _csrf(client)},
        headers={"Origin": BASE, "Referer": f"{BASE}/lab"},
        follow_redirects=False,
    )
    assert res.status_code == 303
    null = client.post("/lab/doctor", data={"csrf": _csrf(client)}, headers={"Origin": "null"})
    assert null.status_code == 403


def test_foreign_host_rejected(client: TestClient) -> None:
    """DNS rebinding: the request is rejected if the Host header is not localhost."""
    assert client.get("/lab", headers={"Host": "evil.example"}).status_code == 400


# --------------------------------------------------------------------------- input validation


def test_invalid_cve_rejected(client: TestClient, fake: FakeLab) -> None:
    assert client.get("/analyze", params={"cve": "nope"}).status_code == 400
    assert client.get("/cve/nope").status_code == 400
    res = client.post(
        "/targets/up",
        data={"cve": "CVE-2021-41773; rm -rf /", "variant": "vulnerable", "csrf": _csrf(client)},
    )
    assert res.status_code == 400
    assert "invalid CVE" in res.text
    assert fake.calls == []


def test_invalid_variant_rejected(client: TestClient, fake: FakeLab) -> None:
    res = client.post(
        "/targets/up",
        data={"cve": "CVE-2021-41773", "variant": "--privileged", "csrf": _csrf(client)},
    )
    assert res.status_code == 400
    assert fake.calls == []


@pytest.mark.parametrize("bad", ["t1;id", "T1", "$(id)", "a b", "--help", "x" * 200])
def test_invalid_target_id_rejected(client: TestClient, fake: FakeLab, bad: str) -> None:
    res = client.post("/targets/down", data={"target_id": bad, "csrf": _csrf(client)})
    assert res.status_code == 400
    assert fake.calls == []


@pytest.mark.parametrize("bad", ["a;b", "-x", "a.b", "%24(id)"])
def test_invalid_run_id_rejected(client: TestClient, bad: str) -> None:
    assert client.get(f"/runs/{bad}").status_code == 400


def test_unknown_run_is_404(client: TestClient) -> None:
    res = client.get("/runs/20990101T000000Z-cve-2099-0000-abcdef")
    assert res.status_code == 404
    assert "Run not found" in res.text


def test_unknown_job_is_404(client: TestClient) -> None:
    assert client.get("/jobs/0123456789abcdef").status_code == 404
    assert client.get("/jobs/../etc").status_code == 404


# --------------------------------------------------------------------------- lab arguments


def test_ssh_command_quotes_every_argument() -> None:
    args = ["target", "up", "CVE-2021-41773", "--variant", "a b'c; id", "$(touch /x)"]
    conn = connection(LabConfig(), Path("/cfg/ssh.config"))
    argv = labclient.build_ssh_command(args, conn)
    assert argv[0] == "ssh" and argv[argv.index("-F") + 1] == "/cfg/ssh.config"
    assert "BatchMode=yes" in argv and "ConnectTimeout=8" in argv
    assert "ForwardAgent=no" in argv and "ForwardX11=no" in argv
    assert argv[-2] == "lima-pyre-lab"
    remote = argv[-1]
    assert remote.startswith(labclient.REMOTE_PREFIX + " ")
    # When the remote shell splits the string, the arguments must come back as-is, no more.
    tail = shlex.split(remote.removeprefix(labclient.REMOTE_PREFIX))
    assert tail == args


def test_ssh_client_uses_argv_list(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(
        argv: Sequence[str],
        *,
        timeout: float,
        on_line: OnLine | None = None,
        stdin_text: str | None = None,
    ) -> CommandResult:
        seen.append(list(argv))
        return CommandResult(0, "[]", "")

    monkeypatch.setattr(labclient, "run_streaming", fake_run)
    lab = labclient.Lab(labclient.SshLabClient())
    lab.target_down("t20261116-cve-2021-41773-vul-abc123")
    assert seen[0][-1].endswith("target down t20261116-cve-2021-41773-vul-abc123")
    lab.detonate_null("cve-2021-41773")
    assert seen[1][-1].endswith("run CVE-2021-41773 --null-poc --json --events")
    with pytest.raises(labclient.InputError):
        lab.target_down("x'; reboot; '")
    with pytest.raises(labclient.InputError):
        lab.target_up("CVE-2021-41773", "evil")
    with pytest.raises(labclient.InputError):
        lab.detonate_null("CVE-2021-41773 --mock")
    with pytest.raises(labclient.InputError):
        lab.export_run("../../etc")
    assert len(seen) == 2
    lab.detonate_null("cve-2021-41773", allowed_egress=["Collab.Example.org", "198.51.100.7"])
    assert seen[2][-1].endswith(
        "--null-poc --json --events --allow-egress collab.example.org --allow-egress 198.51.100.7"
    )
    with pytest.raises(labclient.InputError):
        lab.detonate_null("cve-2021-41773", allowed_egress=["x.example.org; reboot"])
    assert len(seen) == 3


def test_run_streaming_runs_without_shell(tmp_path: Path) -> None:
    import sys

    lines: list[str] = []
    marker = tmp_path / "touched"
    code = "import sys; print('out'); print('err1', file=sys.stderr)"
    res = labclient.run_streaming(
        [sys.executable, "-c", code, f"; touch {marker}"], timeout=30, on_line=lines.append
    )
    assert res.ok and res.stdout == "out\n"
    assert lines == ["err1"]
    assert not marker.exists()


# --------------------------------------------------------------------------- target jobs and SSE


def test_target_up_job_streams_and_shows_handle(client: TestClient, fake: FakeLab) -> None:
    loc = _post(client, "/targets/up", {"cve": "cve-2021-41773", "variant": "patched"})
    job_id = _job_id(loc)

    with client.stream("GET", f"/jobs/{job_id}/events") as stream:
        assert stream.headers["content-type"].startswith("text/event-stream")
        body = "".join(stream.iter_text())
    data = [json.loads(ln[6:]) for ln in body.splitlines() if ln.startswith("data: ")]
    assert data[:2] == ["pulling image", "waiting for readiness"]
    assert "event: done" in body
    assert data[-1] == {"status": "done", "link": "/cve/CVE-2021-41773#target", "error": None}

    assert fake.calls == [
        ["target", "up", "CVE-2021-41773", "--variant", "patched", "--keep", "--json"]
    ]
    page = client.get(f"/jobs/{job_id}").text
    assert HANDLE.run_id in page
    assert "10.89.3.10:80" in page
    assert "/etc/pyre-canary" in page


def test_target_down_job(client: TestClient, fake: FakeLab) -> None:
    job = _wait(client, _post(client, "/targets/down", {"target_id": HANDLE.run_id}))
    assert fake.calls == [["target", "down", HANDLE.run_id]]
    assert job.link == "/lab#targets"
    assert "removed" in "".join(job.lines + [job.result.stdout if job.result else ""])


def test_lab_targets_escape_output(client: TestClient, fake: FakeLab) -> None:
    fake.ls_rows = [
        {
            "id": "abc",
            "run_id": HANDLE.run_id,
            "cve_id": "CVE-2021-41773",
            "variant": "vulnerable",
            "status": "<script>alert(1)</script>",
        }
    ]
    text = client.get("/lab").text
    assert HANDLE.run_id in text
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text
    assert ["target", "ls", "--json"] in fake.calls
    assert HANDLE.run_id in client.get("/cve/CVE-2021-41773").text


def test_lab_unreachable_is_shown(client: TestClient, fake: FakeLab) -> None:
    def broken(
        args: Sequence[str], *, timeout: float, on_line: OnLine | None = None
    ) -> CommandResult:
        return CommandResult(255, "", "ssh: connect to host: Connection refused")

    fake.run = broken  # type: ignore[method-assign]
    text = client.get("/lab").text
    assert "Could not reach the lab" in text and "Connection refused" in text


# --------------------------------------------------------------------------- importing a lab run


def _archive(members: list[tuple[str, bytes | None, bytes]]) -> bytes:
    """Tar from a list of (name, content or None=directory, kind)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == b"dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == b"sym":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            else:
                assert data is not None
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


RID = "20261116T000000Z-cve-2021-41773-abcdef"


@pytest.mark.parametrize(
    "members",
    [
        [("other-run/run.json", b"{}", b"file")],
        [(f"{RID}/../escape.txt", b"x", b"file")],
        [(f"{RID}/raw/link", None, b"sym")],
        [(f"{RID}/raw", None, b"dir")],  # no run.json
    ],
)
def test_import_run_rejects_unsafe_archives(
    tmp_path: Path, members: list[tuple[str, bytes | None, bytes]]
) -> None:
    local = Local(tmp_path / "runs")
    with pytest.raises(PyreError):
        local.import_run(_archive(members), RID)
    assert not (tmp_path / "runs" / RID).exists()
    assert not (tmp_path / "escape.txt").exists()
    assert [p.name for p in (tmp_path / "runs").iterdir()] == []


def test_import_run_replaces_previous_copy(tmp_path: Path) -> None:
    lab = RunStore(tmp_path / "lab")
    rec = pipeline.run("cve-2014-3120", mock=True, store=lab)
    local = Local(tmp_path / "runs")
    data = _tar_of(lab.run_dir(rec.run_id), rec.run_id)
    assert local.import_run(data, rec.run_id) == rec.run_id
    assert local.import_run(data, rec.run_id) == rec.run_id
    assert local.record(rec.run_id).verdict_report.verdict.value == "LEGIT"
    events = local.events(rec.run_id)
    assert isinstance(events[0], RunStarted)
    assert any(isinstance(e, StageChanged) for e in events)
    assert any(isinstance(e, TelemetryObserved) for e in events)


# --------------------------------------------------------------------------- testbed


def test_testbed_page_lists_apps_and_scenarios(client: TestClient) -> None:
    page = client.get("/testbed").text
    assert "tb-flask-debian" in page and "tb-go-scratch" in page
    assert "legit-read" in page and "oob-foreign" in page
    assert "No scenario matrix yet." in page
    assert 'href="/testbed"' in client.get("/lab").text


def test_testbed_check_saves_the_result(client: TestClient, fake: FakeLab) -> None:
    job = _wait(client, _post(client, "/testbed/check", {"app_id": "tb-flask-debian"}))
    assert job.status == "done", job.error
    assert fake.calls[0] == ["testbed", "check", "tb-flask-debian", "--variant", "all", "--json"]
    page = client.get("/testbed").text
    assert "1/1 passed" in page


def test_testbed_run_imports_runs_and_shows_the_matrix(
    client: TestClient, fake: FakeLab, runs_dir: Path
) -> None:
    job = _wait(client, _post(client, "/testbed/run"))
    assert job.status == "done", job.error  # a mismatch is a result, not a failed job
    assert fake.calls[0] == ["testbed", "run", "all", "all", "--variant", "all", "--json"]
    exported = [c for c in fake.calls if c[0] == "export-run"]
    assert len(exported) == 1  # the run that ended in an error is not copied
    good_id = exported[0][1]
    assert (runs_dir / good_id / "run.json").is_file()
    page = client.get("/testbed").text
    assert "1/2 matched" in page
    assert 'id="corner-accuracy"' in page and "1 × LEGIT" in page
    assert f'href="/runs/{good_id}"' in page
    assert "RuntimeError: boom" in page


@pytest.mark.parametrize(
    "form",
    [{"app_id": "tb-nope"}, {"scenario_id": "rm -rf"}, {"app_id": "--help"}],
)
def test_testbed_rejects_unknown_ids(
    client: TestClient, fake: FakeLab, form: dict[str, str]
) -> None:
    res = client.post("/testbed/run", data={"csrf": _csrf(client), **form}, follow_redirects=False)
    assert res.status_code == 400
    assert fake.calls == []


def test_run_page_shows_verdict_history_and_changed_verdicts_page(client: TestClient) -> None:
    rid = _sample(client, "cve-2021-44228")
    text = client.get(f"/runs/{rid}").text
    assert 'id="verdict-history"' in text and "first judgment" in text and "rules@" in text
    page = client.get("/regressions")
    assert page.status_code == 200
    assert "No stored run changes corner under the current rules." in page.text
    assert 'href="/regressions"' in client.get("/runs").text


def test_declared_endpoints_reach_the_lab_command_and_bad_ones_are_refused(
    client: TestClient, fake: FakeLab
) -> None:
    assert 'name="endpoints"' in client.get("/cve/CVE-2021-41773").text
    bad = client.post(
        "/cve/CVE-2021-41773/detonate",
        data={"csrf": _csrf(client), "endpoints": "https://evil.example.org/x"},
    )
    assert bad.status_code == 400 and "invalid endpoint" in bad.text
    assert not [c for c in fake.calls if c[0] == "run"]
    loc = client.post(
        "/cve/CVE-2021-41773/detonate",
        data={"csrf": _csrf(client), "endpoints": "collab.example.org, 198.51.100.7"},
        follow_redirects=False,
    ).headers["location"]
    _wait(client, loc)
    run_call = next(c for c in fake.calls if c[0] == "run")
    assert run_call[-4:] == [
        "--allow-egress",
        "collab.example.org",
        "--allow-egress",
        "198.51.100.7",
    ]


# --------------------------------------------------------------------------- corpus samples, clean check, panel

from pyre import judge as judge_mod
from pyre.clean_check import CleanCheck, HttpRequest, Matcher, VariantResult

CLEAN_CHECK = CleanCheck(
    cve_id="CVE-2014-3120",
    source_run="x",
    source_verdict="TROJANIZED",
    requests=[HttpRequest(method="GET", target="/x")],
    matcher=Matcher(status=200, word="PYRE-CANARY-"),
    validation=[
        VariantResult(
            variant="vulnerable",
            run_id="a",
            works="hit",
            threat="safe",
            status=200,
            matcher_hit=True,
        ),
        VariantResult(
            variant="patched",
            run_id="b",
            works="miss",
            threat="safe",
            status=400,
            matcher_hit=False,
        ),
    ],
)


def test_detonate_a_corpus_sample(client: TestClient, fake: FakeLab) -> None:
    page = client.get("/cve/CVE-2021-41773").text
    assert 'value="trojanized"' in page and "Corpus samples" in page
    fake.calls.clear()
    job = _wait(client, _post(client, "/cve/CVE-2021-41773/detonate", {"sample": "trojanized"}))
    assert job.status == "done"
    assert fake.calls[0] == [
        "run",
        "CVE-2021-41773",
        "--sample",
        "trojanized",
        "--json",
        "--events",
    ]


def test_detonate_your_own_poc(client: TestClient, fake: FakeLab) -> None:
    from pyre.user_poc import UserPoc

    assert 'action="/cve/CVE-2021-41773/upload-poc"' in client.get("/cve/CVE-2021-41773").text
    fake.calls.clear()
    files = [
        ("files", ("exploit.py", b"import requests\n", "text/x-python")),
        ("files", ("helper.py", b"x = 1\n", "text/x-python")),
    ]
    data = {"csrf": _csrf(client), "command": "python3 exploit.py {TARGET_URL}", "listen": "4444"}
    res = client.post(
        "/cve/CVE-2021-41773/upload-poc", data=data, files=files, follow_redirects=False
    )
    assert res.status_code == 303, res.text
    job = _wait(client, str(res.headers["location"]))
    assert job.status == "done", job.error
    assert fake.calls[0] == ["run", "CVE-2021-41773", "--poc-stdin", "--json", "--events"]
    poc = UserPoc.model_validate_json(fake.stdin[-1])  # the files go on stdin only
    assert poc.blobs() == {"exploit.py": b"import requests\n", "helper.py": b"x = 1\n"}
    assert poc.argv() == ["python3", "exploit.py", "{TARGET_URL}"] and poc.listeners == [4444]
    assert not poc.install and poc.packages == []  # an unticked box is not sent by the browser


def test_the_packages_of_your_own_poc_go_to_the_lab(client: TestClient, fake: FakeLab) -> None:
    from pyre.user_poc import UserPoc

    page = client.get("/cve/CVE-2021-41773").text
    assert 'name="install"' in page and 'name="packages"' in page
    data = {
        "csrf": _csrf(client),
        "command": "python3 x.py",
        "install": "1",
        "packages": "pwntools, aiohttp==3.9.5",
    }
    files = [("files", ("x.py", b"import pwn\n", "text/x-python"))]
    url = "/cve/CVE-2021-41773/upload-poc"
    res = client.post(url, data=data, files=files, follow_redirects=False)
    assert res.status_code == 303, res.text
    _wait(client, str(res.headers["location"]))
    poc = UserPoc.model_validate_json(fake.stdin[-1])
    assert poc.install and poc.packages == ["pwntools", "aiohttp==3.9.5"]

    fake.calls.clear()
    for bad in ("git+https://evil.example/x", "--index-url=http://evil.example", "../x"):
        res = client.post(url, data={**data, "packages": bad}, files=files, follow_redirects=False)
        assert res.status_code == 400, bad
    assert fake.calls == []


def _zip_escape() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/cron.d/x", "x")
    return buf.getvalue()


_ZIP_ESCAPE = _zip_escape()


@pytest.mark.parametrize(
    ("files", "command"),
    [
        ([("files", ("p.zip", _ZIP_ESCAPE, "application/zip"))], "python3 x.py"),  # leaves it
        ([("files", ("x.py", b"x", "text/plain"))], ""),  # no command
        ([], "python3 x.py"),  # no files
    ],
)
def test_your_own_poc_is_checked_before_the_lab(
    client: TestClient, fake: FakeLab, files: list[object], command: str
) -> None:
    fake.calls.clear()
    res = client.post(
        "/cve/CVE-2021-41773/upload-poc",
        data={"csrf": _csrf(client), "command": command},
        files=files or [("files", ("", b"", "text/plain"))],
    )
    assert res.status_code == 400 and fake.calls == []


def test_unknown_corpus_sample_is_rejected(client: TestClient, fake: FakeLab) -> None:
    res = client.post(
        "/cve/CVE-2021-41773/detonate", data={"csrf": _csrf(client), "sample": "x; reboot"}
    )
    assert res.status_code == 400 and fake.calls == []


def test_clean_check_job_imports_exports(client: TestClient, fake: FakeLab, runs_dir: Path) -> None:
    job = _wait(client, _post(client, "/cve/CVE-2021-41773/detonate"))
    run_id = job.link.removeprefix("/runs/")
    (runs_dir / run_id / "panel.json").write_text("{}")  # host-side file survives the re-import
    fake.calls.clear()
    job = _wait(client, _post(client, f"/runs/{run_id}/clean-check"))
    assert job.status == "done", job.error
    assert fake.calls == [["clean-check", run_id, "--tools", "--json"], ["export-run", run_id]]
    assert (runs_dir / run_id / "panel.json").read_text() == "{}"
    (runs_dir / run_id / "panel.json").unlink()
    page = client.get(f"/runs/{run_id}").text
    assert "validated in the lab" in page and "pyre-cve-2014-3120-abcd1234.yaml" in page
    res = client.get(f"/runs/{run_id}/clean/pyre-cve-2014-3120-abcd1234.yaml")
    assert res.status_code == 200 and res.text == "id: x\n"
    assert client.get(f"/runs/{run_id}/clean/..%2Frun.json").status_code in (400, 404)


def test_panel_runs_on_the_host_beside_the_rules(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_id = _sample(client, "cve-2021-44228")  # recorded TROJANIZED run
    res = client.post(f"/runs/{run_id}/judge", data={"csrf": _csrf(client)}, follow_redirects=False)
    job = _wait(client, str(res.headers["location"]))
    assert job.status == "failed" and "No judges configured" in (job.error or "")

    cfg = tmp_path / "judges.yaml"
    cfg.write_text("judges:\n  - {name: local, base_url: 'http://127.0.0.1:9/v1', model: m}\n")
    monkeypatch.setenv("PYRE_JUDGES", str(cfg))
    answer = {
        "works": "miss",
        "threat": "hostile",
        "confidence": 1,
        "citations": [0],
        "rationale": "r",
    }

    def transport(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
        return json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()

    real = judge_mod.OpenAICompatClient

    class Fake(real):  # type: ignore[misc, valid-type]
        def __init__(self, **kw: object) -> None:
            super().__init__(transport=transport, recordings=None)

    monkeypatch.setattr(judge_mod, "OpenAICompatClient", Fake)
    job = _wait(client, _post(client, f"/runs/{run_id}/judge"))
    assert job.status == "done", job.error
    page = client.get(f"/runs/{run_id}").text
    assert "LLM panel" in page and "disagree" in page and "MALICIOUS" in page
    assert "TROJANIZED" in page  # the rules verdict is unchanged


# --------------------------------------------------------------------------- static view of the code


def _corpus_run(runs_dir: Path, sample_id: str, ref: str | None = None) -> str:
    """A saved lab run of a corpus sample (from the lab recordings), as the host has it."""
    from datetime import UTC, datetime

    from pyre.artifacts import Observation, PoC, Target
    from pyre.runstore import RunRecord
    from pyre.verdict import verdict_from_observation

    rec_dir = Path(__file__).parent / "recordings" / "lab"
    obs = Observation.model_validate_json(
        (rec_dir / f"corpus-41773-{sample_id}.observation.json").read_text()
    )
    target = Target(cve_id=obs.cve_id, verified_vulnerable=True)
    ref = ref or f"corpus:cve-2021-41773/{sample_id}"
    report = verdict_from_observation(obs, target).model_copy(update={"poc_ref": ref})
    record = RunRecord(
        run_id=obs.run_id,
        created_at=datetime.now(UTC),
        mode="live",
        cve_id=obs.cve_id,
        poc=PoC(cve_id=obs.cve_id, ref=ref, language="python"),
        target=target,
        verdict_report=report,
    )
    RunStore(runs_dir).save(record, obs)
    return obs.run_id


def test_run_page_shows_the_code_and_where_it_meets_the_run(
    client: TestClient, runs_dir: Path
) -> None:
    run_id = _corpus_run(runs_dir, "trojanized")
    page = client.get(f"/runs/{run_id}").text
    assert 'id="code"' in page and "rules: hostile" in page
    assert "ssh_key_read is in the code" in page and "poc.py:20" in page
    assert "Ask the models to read the code" in page


def test_an_uploaded_poc_gets_the_code_card_from_its_run(
    client: TestClient, runs_dir: Path
) -> None:
    src = Path(__file__).parents[1] / "corpus" / "cve-2021-41773" / "trojanized" / "poc.py"
    run_id = _corpus_run(runs_dir, "trojanized", ref="upload:0123456789ab")
    RunStore(runs_dir).save_poc_files(run_id, {"poc.py": src.read_bytes()})
    page = client.get(f"/runs/{run_id}").text
    assert 'id="code"' in page and "ssh_key_read is in the code" in page and "poc.py:20" in page


def _edit_run(runs_dir: Path, run_id: str, **changes: object) -> None:
    store = RunStore(runs_dir)
    obs = store.load_observation(run_id)
    store.save(store.load_record(run_id).model_copy(update=changes), obs)


def test_run_page_says_the_poc_could_not_run_and_what_to_install(
    client: TestClient, runs_dir: Path
) -> None:
    from pyre.artifacts import Target
    from pyre.verdict import verdict_from_observation

    run_id = _corpus_run(runs_dir, "inert")
    obs = RunStore(runs_dir).load_observation(run_id)
    obs = obs.model_copy(update={"poc_exit": 1, "events": []})
    target = Target(cve_id=obs.cve_id, verified_vulnerable=True)
    claim = "Traceback (most recent call last):\nModuleNotFoundError: No module named 'pwn'\n"
    _edit_run(
        runs_dir, run_id, poc_claim=claim, verdict_report=verdict_from_observation(obs, target)
    )
    page = client.get(f"/runs/{run_id}").text
    assert 'id="not-run"' in page and "NOT RUN" in page and "INCONCLUSIVE" in page
    assert "pwntools" in page and "#own-poc" in page
    assert 'id="packages"' not in page  # nothing was installed


def test_run_page_lists_the_installed_packages(client: TestClient, runs_dir: Path) -> None:
    from pyre.artifacts import PackageInstall

    run_id = _corpus_run(runs_dir, "trojanized")
    pk = PackageInstall(
        packages=["docopt==0.6.2"],
        problems=["nope: not on PyPI"],
        exit_code=1,
        seconds=3.0,
        log_tail="<script>alert(1)</script>",
    )
    _edit_run(runs_dir, run_id, packages=pk)
    page = client.get(f"/runs/{run_id}").text
    assert 'id="packages"' in page and "docopt==0.6.2" in page and "nope: not on PyPI" in page
    assert "install failed (exit code 1)" in page and "<script>alert(1)" not in page


def test_no_code_card_when_the_source_is_not_here(client: TestClient) -> None:
    run_id = _sample(client, "cve-2021-44228")  # a recorded mock run: no source on disk
    assert 'id="code"' not in client.get(f"/runs/{run_id}").text


def test_code_review_job_runs_on_the_host(
    client: TestClient, runs_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_id = _corpus_run(runs_dir, "malicious")
    cfg = tmp_path / "judges.yaml"
    cfg.write_text("judges:\n  - {name: local, base_url: 'http://127.0.0.1:9/v1', model: m}\n")
    monkeypatch.setenv("PYRE_JUDGES", str(cfg))
    answer = {
        "intent": "hostile",
        "confidence": 0.9,
        "citations": [{"file": "poc.py", "line": 19}],
        "rationale": "steals",
    }

    def transport(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
        return json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()

    real = judge_mod.OpenAICompatClient

    class Fake(real):  # type: ignore[misc, valid-type]
        def __init__(self, **kw: object) -> None:
            super().__init__(transport=transport, recordings=None)

    monkeypatch.setattr(judge_mod, "OpenAICompatClient", Fake)
    job = _wait(client, _post(client, f"/runs/{run_id}/code-review"))
    assert job.status == "done", job.error
    page = client.get(f"/runs/{run_id}").text
    assert "LLM review: hostile" in page and "Review the code again" in page
    assert "MALICIOUS" in page  # the rules verdict is unchanged


# --------------------------------------------------------------------------- CTF lab


def test_ctf_from_build_to_solved_and_stopped(
    client: TestClient, fake: FakeLab, runs_dir: Path
) -> None:
    import gzip
    import shutil

    rec = pipeline.run("cve-2014-3120", mock=True, store=fake.lab_store)
    rid = rec.run_id
    shutil.copytree(fake.lab_store.run_dir(rid), runs_dir / rid)  # the host has the run too

    job = _wait(client, _post(client, f"/runs/{rid}/ctf"))
    assert job.status == "done", job.error
    assert fake.calls[:2] == [["ctf", "build", rid, "--json"], ["export-run", rid]]
    cid = (job.link or "").removeprefix("/ctf/")

    assert "Apache info leak" in client.get("/ctf").text
    assert f"/ctf/{cid}" in client.get(f"/runs/{rid}").text  # the run page lists it
    page = client.get(f"/ctf/{cid}").text
    assert "solve proven" in page and "Start the machine" in page

    res = client.post(
        f"/ctf/{cid}/flag", data={"csrf": _csrf(client), "flag": "PYRE{nope}"},
        follow_redirects=True,
    )  # fmt: skip
    assert "Not the flag" in res.text
    flag = (runs_dir / rid / "ctf" / cid / "flag.txt").read_text().strip()
    res = client.post(
        f"/ctf/{cid}/flag", data={"csrf": _csrf(client), "flag": flag}, follow_redirects=True
    )
    assert "Correct flag" in res.text

    SSH_FORWARDS.clear()
    job = _wait(client, _post(client, f"/ctf/{cid}/start"))
    assert job.status == "done", job.error
    up = next(c for c in fake.calls if c[:2] == ["ctf", "up"])
    port = int(up[up.index("--port") + 1])
    assert 18080 <= port < 18180
    assert SSH_FORWARDS and f"127.0.0.1:{port}:127.0.0.1:{port}" in SSH_FORWARDS[0].argv
    assert f"http://127.0.0.1:{port}/" in client.get(f"/ctf/{cid}").text

    job = _wait(client, _post(client, f"/ctf/{cid}/stop"))
    assert job.status == "done", job.error
    assert not SSH_FORWARDS[0].alive
    assert "Start the machine" in client.get(f"/ctf/{cid}").text

    data = client.get(f"/ctf/{cid}/download")
    assert data.headers["content-type"] == "application/gzip"
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data.content))) as tar:
        names = tar.getnames()
    assert f"{cid}/solve/solve.py" in names and f"{cid}/flag.txt" in names
    assert f"{cid}/challenge.json" not in names


def test_unknown_or_malformed_challenges_are_not_found(client: TestClient) -> None:
    assert client.get("/ctf/cve-2021-41773-000000").status_code == 404
    assert client.get("/ctf/not-a-challenge").status_code == 404
    res = client.post(
        "/ctf/not-a-challenge/start", data={"csrf": _csrf(client)}, follow_redirects=False
    )
    assert res.status_code == 404


def test_ctf_page_without_the_lab_vm(fake: FakeLab, runs_dir: Path, tmp_path: Path) -> None:
    vm = LabVm(runner=FakeLimactl("Stopped"), repo_root=tmp_path, cache_s=0)
    app = create_app(fake, runs_dir=runs_dir, vm=vm, tunnels=Tunnels(spawn=_fake_ssh))
    with TestClient(app, base_url=BASE) as c:
        page = c.get("/ctf").text
    assert "No challenges yet" in page and "lab VM is not running" in page


# ---------- setup check: the user's own files against the CVE ----------


def test_cve_page_offers_the_setup_check(client: TestClient) -> None:
    html = client.get("/cve/CVE-2021-41773").text
    assert 'action="/cve/CVE-2021-41773/setup-check"' in html
    assert 'enctype="multipart/form-data"' in html


def test_setup_check_answers_with_the_fix(client: TestClient) -> None:
    files = [
        ("files", ("Dockerfile", b"FROM httpd:2.4.49\n", "text/plain")),
        (
            "files",
            ("httpd.conf", b"<Directory />\n  Require all granted\n</Directory>\n", "text/plain"),
        ),
    ]
    res = client.post("/cve/CVE-2021-41773/setup-check", data={"csrf": _csrf(client)}, files=files)
    assert res.status_code == 200, res.text
    html = res.text
    assert "Affected (per the advisory)" in html and "Dockerfile:1" in html
    assert "Not tested in the lab" in html
    assert "httpd:2.4.51" in html  # the first release past the incomplete fix too
    assert "Require all denied" in html  # the missing mitigation, with what to do


def test_setup_check_refuses_binary_files_and_needs_csrf(client: TestClient) -> None:
    files = [("files", ("Dockerfile", b"\xff\xfe\x00bin", "application/octet-stream"))]
    res = client.post("/cve/CVE-2021-41773/setup-check", data={"csrf": _csrf(client)}, files=files)
    assert res.status_code == 400 and "not a text file" in res.text
    res = client.post("/cve/CVE-2021-41773/setup-check", data={"csrf": "x"}, files=files)
    assert res.status_code in (400, 403)


def test_setup_answer_shows_the_edits_and_carries_the_files_for_the_next_step(
    client: TestClient,
) -> None:
    files = [
        ("files", ("Dockerfile", b"FROM httpd:2.4.49\n", "text/plain")),
        (
            "files",
            ("httpd.conf", b"<Directory />\n  Require all granted\n</Directory>\n", "text/plain"),
        ),
    ]
    html = client.post(
        "/cve/CVE-2021-41773/setup-check", data={"csrf": _csrf(client)}, files=files
    ).text
    assert (
        'class="dl del">-FROM httpd:2.4.49<' in html
        and 'class="dl add">+FROM httpd:2.4.51<' in html
    )
    assert 'class="dl add">+    Require all denied<' in html
    # the lab test form: the files posted back, PYRE's mitigation edit editable
    assert 'action="/cve/CVE-2021-41773/setup-lab"' in html
    assert 'name="fname" value="httpd.conf"' in html
    assert 'name="mitigation:httpd.conf"' in html
    assert 'name="ask_model" value="1"' in html  # the model is optional, asked on request


def test_setup_check_reposted_texts_ask_the_model(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PYRE_JUDGES", str(tmp_path / "none.yaml"))  # no model configured
    data = {
        "csrf": _csrf(client),
        "fname": ["Dockerfile"],
        "ftext": ["FROM httpd:2.4.49\r\n"],
        "ask_model": "1",
    }
    html = client.post("/cve/CVE-2021-41773/setup-check", data=data).text
    assert "Affected (per the advisory)" in html
    assert "No model configured" in html  # an answer without the model, and how to add one


def test_setup_lab_sends_the_files_on_stdin_and_renders_the_cases(
    client: TestClient, fake: FakeLab
) -> None:
    data = {
        "fname": ["Dockerfile", "httpd.conf"],
        "ftext": ["FROM httpd:2.4.49\n", "<Directory />\n  Require all granted\n</Directory>\n"],
        "mitigation:httpd.conf": "<Directory />\n  Require all denied\n</Directory>\n",
        "stress": "1",
    }
    loc = _post(client, "/cve/CVE-2021-41773/setup-lab", data)
    assert _wait(client, loc).status == "done"
    call = next(c for c in fake.calls if c[:1] == ["setup-lab"])
    assert call == ["setup-lab", "CVE-2021-41773", "--stdin", "--json"]  # no file in the argv
    spec = json.loads(fake.stdin[-1])
    assert [f["name"] for f in spec["files"]] == ["Dockerfile", "httpd.conf"]
    assert "Require all denied" in spec["mitigation"]["httpd.conf"]
    html = client.get(loc).text
    assert "Your setup in the lab" in html and "your own edit" in html
    assert ">exploitable<" in html and ">exploit failed<" in html
    assert spec["stress"] is True
    assert "Mitigation stress test" in html and ">got through<" in html
    assert "/icons/.%%32%65{canary}" in html and "got past your mitigation" in html


def test_run_streaming_writes_stdin_text() -> None:
    res = labclient.run_streaming(["cat"], timeout=10, stdin_text="files on stdin\n")
    assert res.ok and res.stdout == "files on stdin\n"


def test_version_sweep_runs_in_the_lab_and_shows_on_the_cve_page(
    client: TestClient, fake: FakeLab
) -> None:
    html = client.get("/cve/CVE-2021-41773").text
    assert 'action="/cve/CVE-2021-41773/sweep"' in html and "Run version sweep" in html
    loc = _post(client, "/cve/CVE-2021-41773/sweep")
    job = _wait(client, loc)
    assert job.status == "done" and job.link == "/cve/CVE-2021-41773#sweep"
    assert ["sweep", "CVE-2021-41773", "--json"] in fake.calls
    html = client.get("/cve/CVE-2021-41773").text
    assert "The lab agrees with the advisories." in html
    assert ">exploited<" in html and ">CVE-2021-42013<" in html and "known related" in html
    assert "Sweep again" in html


def test_the_demo_setup_loads_pyres_sample_and_its_weak_mitigation(client: TestClient) -> None:
    html = client.get("/cve/CVE-2021-41773").text
    assert "Try the demo setup" in html
    res = client.post("/cve/CVE-2021-41773/setup-check", data={"csrf": _csrf(client), "demo": "1"})
    assert res.status_code == 200, res.text
    page = res.text
    assert "httpd.conf" in page and "Dockerfile" in page
    # the editor holds the demo's hand-written rule, not PYRE's edit
    assert "weak on purpose" in page and "RewriteCond %{THE_REQUEST}" in page
    assert 'name="stress"' in page
