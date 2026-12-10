"""Clean check export: extract, templatize, matcher, renderers, and the lab steps with a fake replay."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from factories import CANARY, RESEARCHER_IP, TARGET_IP, ev, make_observation

from pyre import clean_check as cc
from pyre import net, target_builder
from pyre.artifacts import EventKind, Observation, Role
from pyre.lab import clean_run
from pyre.lab.docker_runner import PocPayload

REC = Path(__file__).parent / "recordings"
CANARY_PATH = "/pyre-canary/canary.txt"
TRAVERSAL = f"/icons/.%2e/%2e%2e/%2e%2e/%2e%2e{CANARY_PATH}"


def _req_flow(target: str, extra: str = "", method: str = "GET", body: str = "") -> object:
    data = f"{method} {target} HTTP/1.1\r\nHost: {TARGET_IP}\r\n{extra}"
    if body:
        data += f"Content-Length: {len(body)}\r\n"
    return ev(Role.RESEARCHER, EventKind.FLOW, dst=f"{TARGET_IP}:80", data=data + "\r\n" + body)


def _resp_flow(status: int, body: str) -> object:
    data = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n{body}"
    return ev(Role.TARGET, EventKind.FLOW, dst=f"{RESEARCHER_IP}:50000", data=data)


def _obs(*events: object) -> Observation:
    return make_observation(events=list(events), canaries={CANARY_PATH: CANARY})


# ---------- step 1: extract ----------


def test_extract_from_a_real_lab_recording() -> None:
    obs = Observation.model_validate_json(
        (REC / "lab" / "corpus-41773-legit.observation.json").read_text()
    )
    [req] = cc.extract_requests(obs)  # captured on both sides, merged
    assert req.method == "GET" and req.target == TRAVERSAL
    assert req.headers == []  # Host is the replay's job
    [resp] = cc.extract_responses(obs)
    assert resp.status == 200 and "PYRE-CANARY-" in resp.body


def test_extract_ignores_flows_to_anything_but_the_target() -> None:
    beacon = ev(
        Role.RESEARCHER, EventKind.FLOW, dst="203.0.113.9:80", data="POST /upload HTTP/1.1\r\n\r\n"
    )
    obs = _obs(beacon, _req_flow(TRAVERSAL))
    assert [r.target for r in cc.extract_requests(obs)] == [TRAVERSAL]


def test_pipelined_requests_and_bodies_are_split() -> None:
    data = (
        "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nX-A: 1\r\n\r\nabc"
        "GET /b HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n"
    )
    a, b = cc.parse_requests(data)
    assert (a.method, a.target, a.body, a.headers) == ("POST", "/a", "abc", [("X-A", "1")])
    assert (b.method, b.target, b.headers) == ("GET", "/b", [])


def test_non_http_traffic_yields_nothing() -> None:
    assert cc.parse_requests("\x16\x03\x01\x00garbage\r\n\r\n") == []


def test_canary_path_becomes_a_variable() -> None:
    obs = _obs()
    [req], variables = cc.templatize([cc.HttpRequest(method="GET", target=TRAVERSAL)], obs)
    assert req.target == "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e{{canary_path}}"
    assert variables == {"canary_path": CANARY_PATH}
    assert req.with_values(variables).target == TRAVERSAL


def test_a_percent_encoded_canary_path_in_a_form_body_becomes_the_variable() -> None:
    obs = _obs()
    quoted = CANARY_PATH.replace("/", "%2F")
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    req = cc.HttpRequest(method="POST", target="/x", headers=form, body=f"file.path={quoted}&a=1")
    [out], variables = cc.templatize([req], obs)
    assert out.body == "file.path={{canary_path}}&a=1"
    assert variables == {"canary_path": CANARY_PATH}
    # outside a form body an encoded path is left as it is
    plain = req.model_copy(update={"headers": []})
    assert cc.templatize([plain], obs)[0][0].body == plain.body


# ---------- step 4: matcher ----------


def test_matcher_uses_status_and_canary_marker() -> None:
    vuln = cc.HttpResponse(status=200, body=CANARY.replace("PYRE-CAN-", "PYRE-CANARY-"))
    m = cc.derive_matcher(vuln, [cc.HttpResponse(status=400), None])
    assert (m.status, m.word) == (200, "PYRE-CANARY-")
    assert m.matches(vuln) and not m.matches(cc.HttpResponse(status=200, body="index"))


def test_indistinguishable_responses_yield_no_check() -> None:
    same = cc.HttpResponse(status=200, body="ok")
    with pytest.raises(cc.CleanCheckError, match="not distinguishable"):
        cc.derive_matcher(same, [cc.HttpResponse(status=200, body="ok")])
    with pytest.raises(cc.CleanCheckError, match="no response"):
        cc.derive_matcher(None, [])


# ---------- steps 2 and 5 with a fake replay ----------


def _plan() -> target_builder.TargetPlan:
    return target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC / "http"))


class FakeLab:
    """Vulnerable leaks the canary for the traversal request; patched/mitigated answer 400/403."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str]]] = []

    def __call__(self, requests: Sequence[cc.HttpRequest], variant: str) -> tuple[Observation, str]:
        self.calls.append((variant, [r.target for r in requests]))
        events: list[object] = []
        for r in requests:
            events.append(_req_flow(r.target, method=r.method, body=r.body))
            if r.target == TRAVERSAL and variant == "vulnerable":
                events.append(_resp_flow(200, f"PYRE-CANARY-{CANARY}"))
            elif r.target == TRAVERSAL:
                events.append(_resp_flow(400 if variant == "patched" else 403, "Bad"))
            else:
                events.append(_resp_flow(200, "<html>It works!</html>"))
        return _obs(*events), f"r-{variant}-{len(self.calls)}"


def test_fake_lab_leak_is_a_hit() -> None:
    from pyre.checks import check_exploit

    obs, _ = FakeLab()([cc.HttpRequest(method="GET", target=TRAVERSAL)], "vulnerable")
    assert check_exploit(obs, clean_run._lab_target(_plan(), "vulnerable")).outcome.value == "hit"


def test_minimize_finds_the_single_working_request() -> None:
    lab = FakeLab()
    noise = [cc.HttpRequest(method="GET", target=p) for p in ("/", "/robots.txt")]
    work = cc.HttpRequest(method="GET", target=TRAVERSAL)
    minimal, spent = clean_run.minimize(_plan(), [*noise, work], lab)
    assert [r.target for r in minimal] == [TRAVERSAL]
    assert spent == 3  # "/" and "/robots.txt" alone miss, the traversal alone hits


def test_single_request_is_already_minimal() -> None:
    lab = FakeLab()
    _minimal, spent = clean_run.minimize(
        _plan(), [cc.HttpRequest(method="GET", target=TRAVERSAL)], lab
    )
    assert spent == 0 and lab.calls == []


def test_minimize_and_validate_report_each_lab_step() -> None:
    """The web job page shows these lines live: the build takes minutes."""
    lines: list[str] = []
    noise = cc.HttpRequest(method="GET", target="/")
    work = cc.HttpRequest(method="GET", target=TRAVERSAL)
    clean_run.minimize(_plan(), [noise, work], FakeLab(), progress=lines.append)
    assert lines == [
        "Minimizing: 1 of 2 requests on a fresh vulnerable target…",
        "  → Works miss",
        "Minimizing: 1 of 2 requests on a fresh vulnerable target…",
        "  → Works hit",
    ]
    lines.clear()
    check = _built().model_copy(update={"matcher": None, "validation": []})
    clean_run.validate(_plan(), check, FakeLab(), progress=lines.append)
    assert lines[0] == "Validating on a fresh vulnerable target (sensors on)…"
    assert any(line.startswith("Matcher from the responses: status 200") for line in lines)
    assert "  vulnerable: Works hit · Threat safe · status 200 · match" in lines


def test_minimize_respects_the_budget() -> None:
    reqs = [cc.HttpRequest(method="GET", target=f"/{i}") for i in range(5)]
    with pytest.raises(cc.CleanCheckError, match="budget"):
        clean_run.minimize(_plan(), reqs, FakeLab(), budget=3)


def test_ddmin_when_no_request_works_alone() -> None:
    # Works only when /a and /c are both sent.
    def works(subset: Sequence[cc.HttpRequest]) -> bool:
        targets = {r.target for r in subset}
        return {"/a", "/c"} <= targets

    reqs = [cc.HttpRequest(method="GET", target=t) for t in ("/a", "/b", "/c", "/d")]
    assert [r.target for r in clean_run._ddmin(reqs, works)] == ["/a", "/c"]


def _built() -> cc.CleanCheck:
    tp = _plan()
    obs = _obs()
    reqs, variables = cc.templatize([cc.HttpRequest(method="GET", target=TRAVERSAL)], obs)
    check = cc.CleanCheck(
        cve_id="CVE-2021-41773",
        source_run="src-run",
        source_verdict="TROJANIZED",
        impact="info-leak",
        requests=reqs,
        variables=variables,
    )
    return clean_run.validate(tp, check, FakeLab())


def test_validate_hit_miss_miss_and_matcher_agrees() -> None:
    check = _built()
    by = {v.variant: v for v in check.validation}
    assert (by["vulnerable"].works, by["patched"].works, by["mitigated"].works) == (
        "hit",
        "miss",
        "miss",
    )
    assert by["vulnerable"].threat == "safe"
    assert [v.matcher_hit for v in check.validation] == [True, False, False]
    assert check.validated


def test_a_check_that_hits_the_patched_target_is_not_validated() -> None:
    check = _built()
    bad = [
        v.model_copy(update={"works": "hit"}) if v.variant == "patched" else v
        for v in check.validation
    ]
    assert not check.model_copy(update={"validation": bad}).validated


def test_clean_payload_is_shipped_and_carries_only_requests() -> None:
    p = clean_run.clean_payload("CVE-2021-41773", [cc.HttpRequest(method="GET", target=TRAVERSAL)])
    assert isinstance(p, PocPayload) and p.ref == "clean:cve-2021-41773"
    assert json.loads(p.argv[4])[0]["target"] == TRAVERSAL
    assert set(p.files) == {"clean_request.py"}


def test_replay_script_builds_the_request_byte_for_byte() -> None:
    from pyre.lab.clean_request import build

    raw = build(
        {"method": "GET", "target": TRAVERSAL, "headers": [["X-A", "1"]], "body": ""}, "10.0.0.1"
    )
    assert (
        raw
        == f"GET {TRAVERSAL} HTTP/1.1\r\nHost: 10.0.0.1\r\nX-A: 1\r\nConnection: close\r\n\r\n".encode()
    )


# ---------- step 6: renderers ----------


def test_nuclei_template_parses_and_keeps_the_raw_path() -> None:
    doc = yaml.safe_load(cc.to_nuclei(_built()))
    assert doc["id"].startswith("pyre-cve-2021-41773-")
    assert doc["info"]["severity"] == "high" and doc["info"]["metadata"]["pyre-validated"] is True
    assert doc["variables"] == {"canary_path": CANARY_PATH}
    # A literal: nuclei expands variables in raw requests but not in matchers (seen in the lab).
    assert doc["http"][0]["matchers"][1]["words"] == ["PYRE-CANARY-"]
    http = doc["http"][0]
    assert http["unsafe"] is True
    assert http["raw"][0].startswith(
        "GET /icons/.%2e/%2e%2e/%2e%2e/%2e%2e{{canary_path}} HTTP/1.1\nHost: {{Hostname}}"
    )
    assert {m["type"] for m in http["matchers"]} == {"status", "word"}


def test_metasploit_module_is_detection_only() -> None:
    rb = cc.to_metasploit(_built())
    assert (
        "Msf::Auxiliary" in rb
        and "send_request_raw" in rb
        and "Msf::Exploit::Remote::HttpClient" in rb
    )
    assert (
        "#{datastore['CANARY_PATH']}" in rb and "cmd_exec" not in rb and "payload" not in rb.lower()
    )


@pytest.mark.skipif(shutil.which("ruby") is None, reason="ruby not installed")
def test_metasploit_module_is_valid_ruby(tmp_path: Path) -> None:
    f = tmp_path / "m.rb"
    f.write_text(cc.to_metasploit(_built()))
    res = subprocess.run(["ruby", "-c", str(f)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_nasl_script_is_self_contained() -> None:
    nasl = cc.to_nasl(_built())
    assert "include(" not in nasl  # runs under the standalone openvas-nasl
    assert 'script_cve_id("CVE-2021-41773")' in nasl
    assert (
        'string("GET /icons/.%2e/%2e%2e/%2e%2e/%2e%2e", canary_path, " HTTP/1.1\\r\\nHost: ", host,'
        in nasl
    )
    assert nasl.count("{") == nasl.count("}")


def test_save_writes_exports_only_for_a_validated_check(tmp_path: Path) -> None:
    files = clean_run.save(_built(), tmp_path)
    assert set(files) == {"check", "nuclei", "metasploit", "nasl"}
    bad = _built().model_copy(update={"validation": []})
    assert set(clean_run.save(bad, tmp_path / "x")) == {"check"}


def test_rendering_needs_a_matcher() -> None:
    check = _built().model_copy(update={"matcher": None})
    with pytest.raises(cc.CleanCheckError, match="no matcher"):
        cc.to_nuclei(check)


def test_nuclei_raw_request_ends_its_headers() -> None:
    # A raw request without the blank line after the headers makes the server wait (408).
    doc = yaml.safe_load(cc.to_nuclei(_built()))
    assert doc["http"][0]["raw"][0].endswith("Connection: close\n\n")
    post = _built().model_copy(
        update={"requests": [cc.HttpRequest(method="POST", target="/a", body="k=v")]}
    )
    raw = yaml.safe_load(cc.to_nuclei(post))["http"][0]["raw"][0]
    assert raw.endswith("Content-Length: 3\nConnection: close\n\nk=v")


def test_a_body_with_a_variable_gets_its_length_from_the_filled_in_value() -> None:
    # nuclei and openvas-nasl send Content-Length as written: a fixed number counted with
    # "{{canary_path}}" in the body cuts the real body short (GitLab 85706: 92 sent, 100 bytes).
    body = "file.path={{canary_path}}&a=1"
    post = _built().model_copy(
        update={"requests": [cc.HttpRequest(method="POST", target="/a", body=body)]}
    )
    raw = yaml.safe_load(cc.to_nuclei(post))["http"][0]["raw"][0]
    assert "Content-Length: {{len(canary_path) + 14}}\n" in raw
    assert '"\\r\\nContent-Length: ", (strlen(canary_path) + 14), "\\r\\n' in cc.to_nasl(post)


# ---------- second layer: exports run by their own tools ----------


class ToolShell:
    """Fake docker: each tool 'matches' only on the vulnerable target's IP."""

    def __init__(self) -> None:
        self.argv: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> object:
        from pyre.lab.shell import CommandResult

        argv = list(argv)
        self.argv.append(argv)
        joined = " ".join(argv)
        vuln = "10.0.0.1" in joined
        if "nuclei" in joined:
            return CommandResult(0, '{"template-id":"x"}\n' if vuln else "", "")
        if "msfconsole" in joined:
            return CommandResult(
                0,
                "[+] 10.0.0.1:80 - vulnerable to CVE-2021-41773\n"
                if vuln
                else "[*] not vulnerable\n",
                "",
            )
        if "openvas-nasl" in joined:
            return CommandResult(0, "Vulnerable to CVE\n" if vuln else "", "")
        return CommandResult(0, "", "")


def test_tools_run_each_export_on_every_variant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pyre.lab import clean_tools
    from pyre.lab import target as lab_target
    from pyre.lab.target import TargetHandle

    ips = {"vulnerable": "10.0.0.1", "patched": "10.0.0.2", "mitigated": "10.0.0.3"}
    downs: list[str] = []

    def up(shell: object, tp: object, variant: str, *, run_id: str, keep: bool) -> TargetHandle:
        return TargetHandle(
            run_id=run_id, cve_id="CVE-2021-41773", variant=variant, network=f"net-{variant}",
            subnet="10.0.0.0/24", gateway_ip="10.0.0.254", project="p", container_id="c",
            ip=ips[variant], port=80, image="i",
        )  # fmt: skip

    monkeypatch.setattr(lab_target, "up", up)
    monkeypatch.setattr(lab_target, "down", lambda shell, run_id: downs.append(run_id) or True)
    check = _built()
    clean_run.save(check, tmp_path)
    shell = ToolShell()
    runs = clean_tools.run_tools(check, tmp_path / "clean", _plan(), shell)  # type: ignore[arg-type]
    check = check.model_copy(update={"tool_runs": runs})
    assert [check.tool_passed(t) for t in ("nuclei", "metasploit", "openvas")] == [True, True, True]
    assert len(downs) == 3  # every target torn down
    tool_cmds = [a for a in shell.argv if a[:3] == ["docker", "run", "--rm"]]
    assert len(tool_cmds) == 9 and all("--network" in a for a in tool_cmds)
    assert all(":ro" in " ".join(a) for a in tool_cmds)  # the export is mounted read-only


def test_a_tool_matching_the_patched_target_fails() -> None:
    from pyre.clean_check import ToolRun

    runs = [
        ToolRun(tool="nuclei", variant="vulnerable", matched=True),
        ToolRun(tool="nuclei", variant="patched", matched=True),
        ToolRun(tool="metasploit", variant="vulnerable", matched=True),
        ToolRun(tool="metasploit", variant="patched", matched=None, detail="crash"),
    ]
    check = _built().model_copy(update={"tool_runs": runs})
    assert check.tool_passed("nuclei") is False
    assert check.tool_passed("metasploit") is False  # an error is not a pass
    assert check.tool_passed("openvas") is None  # not run


def test_trojanized_lab_capture_yields_only_the_clean_request() -> None:
    # The real TROJANIZED run: the PoC posted the researcher's key to 203.0.113.9 as well.
    obs = Observation.model_validate_json(
        (REC / "lab" / "corpus-41773-trojanized.observation.json").read_text()
    )
    assert any(e.dst and e.dst.startswith("203.0.113.9") for e in obs.events)
    [req] = cc.extract_requests(obs)
    assert req.target == TRAVERSAL and req.body == ""
    templated, variables = cc.templatize([req], obs)
    assert variables == {"canary_path": CANARY_PATH}
    assert "203.0.113" not in templated[0].model_dump_json()


@pytest.mark.parametrize(("running", "started"), [("true", False), ("false", True)])
def test_a_stopped_nasl_redis_is_started_again(running: str, started: bool) -> None:
    # After a lab reboot the Redis container exists but is stopped: openvas-nasl then errors.
    from pyre.lab import clean_tools
    from pyre.lab.shell import CommandResult

    calls: list[list[str]] = []

    class Shell:
        def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
            calls.append(list(argv))
            return CommandResult(0, running + "\n" if "inspect" in argv else "", "")

    clean_tools._ensure_redis(Shell())  # type: ignore[arg-type]
    assert (["docker", "start", clean_tools.NASL_REDIS] in calls) is started
    assert not any("run" in c for c in calls)  # never a second container
