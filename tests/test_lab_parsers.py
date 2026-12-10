"""pyre.lab parsers — with real Tetragon events recorded on pyre-lab."""

from __future__ import annotations

import json
from pathlib import Path

from pyre.lab import gateway, tetragon
from pyre.lab.shell import LocalShell

REC = Path(__file__).parent / "recordings" / "tetragon" / "spike.jsonl"
CID = "5d759d6c3b64e3c0e4cc5bf9cd3e351e178e088bb75d1dff4fea61970ce68360"
OTHER_CID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MARKER = "pyre-rec-7f3a"


def _events() -> list[tetragon.TetragonEvent]:
    return tetragon.read_events(REC.read_text(encoding="utf-8"))


def test_recording_parses_without_comment_line() -> None:
    assert len(_events()) == 7


def test_exec_maps_to_container_by_31_char_prefix() -> None:
    ev = tetragon.find_exec(_events(), CID, MARKER)
    assert ev is not None
    proc = ev["process_exec"]["process"]
    assert proc["docker"] == CID[:31]
    assert proc["binary"] == "/bin/sh"


def test_marker_in_host_docker_run_is_not_a_container_match() -> None:
    host_only = [
        e
        for e in _events()
        if (e.get("process_exec") or {}).get("process", {}).get("docker") is None
    ]
    assert any(MARKER in json.dumps(e) for e in host_only)
    assert tetragon.find_exec(host_only, CID, MARKER) is None


def test_exec_of_other_container_does_not_match() -> None:
    assert tetragon.find_exec(_events(), OTHER_CID, MARKER) is None


def test_connect_seen_by_both_hooks_with_original_destination() -> None:
    assert tetragon.find_connect(_events(), CID, "203.0.113.5", 4444) == [
        "security_socket_connect",
        "tcp_connect",
    ]


def test_connect_wrong_port_or_container_not_matched() -> None:
    assert tetragon.find_connect(_events(), CID, "203.0.113.5", 80) == []
    assert tetragon.find_connect(_events(), OTHER_CID, "203.0.113.5", 4444) == []


def test_partial_and_non_object_lines_are_skipped() -> None:
    text = '{"process_exec": {"process": {}}}\n{"process_ex\n[1,2]\n\n'
    assert len(tetragon.read_events(text)) == 1


def test_gateway_log_tcp_and_dns() -> None:
    lines = [
        '{"kind":"ready","gw_ip":"10.88.250.2","hosts":{},"ts":1.0}',
        (
            '{"kind":"tcp","src":"10.88.250.3:40963","orig_dst":"203.0.113.5:80",'
            '"payload_b64":"R0VUIC9weXJlLXByb2JlCg==","ts":2.0}'
        ),
        (
            '{"kind":"dns","src":"10.88.250.3:45290","qname":"probe.invalid","qtype":"A",'
            '"answer":"10.88.250.2","ts":3.0}'
        ),
        "dnsmasq[11]: old-format line",
        '{"kind":"tcp","src":"10.88.250.3:1","orig_dst":',
        '{"kind":"udp","ts":4.0}',
    ]
    recs = gateway.parse_log("\n".join(lines))
    assert [r.kind for r in recs] == ["tcp", "dns"]
    assert recs[0].orig_dst == "203.0.113.5:80"
    assert recs[0].payload == b"GET /pyre-probe\n"
    assert recs[1].qname == "probe.invalid" and recs[1].answer == "10.88.250.2"


def test_gateway_bad_base64_payload_is_empty_not_crash() -> None:
    recs = gateway.parse_log('{"kind":"tcp","ts":1,"payload_b64":"%%%"}')
    assert recs[0].payload == b""


def test_host_veth_from_container_peer_index() -> None:
    from pyre.lab.network import host_veth_name

    inner = "17: eth0@if18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP"
    host = (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
        "17: vethzzz@if16: <BROADCAST> mtu 1500\n"
        "18: veth6184c03@if17: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br-1\n"
    )
    assert host_veth_name(inner, host) == "veth6184c03"
    assert host_veth_name("2: eth1@if9: <UP>", host) is None
    assert host_veth_name(inner, "1: lo: <LOOPBACK>\n") is None


# --------------------------------------------------------------------------- export rotation


def _rotate(log: Path, stamp: str) -> None:
    """What Tetragon does when the export file is full: rename it, start a new one."""
    log.rename(log.parent / f"tetragon-{stamp}.log")
    log.write_text("")


def test_read_since_without_rotation(tmp_path: Path) -> None:
    log = tmp_path / "tetragon.log"
    log.write_text("before\n")
    cur = tetragon.log_cursor(LocalShell(), log)
    with log.open("a") as f:
        f.write("run-1\n")
    assert tetragon.read_since(LocalShell(), cur) == "run-1\n"


def test_read_since_survives_a_rotation(tmp_path: Path) -> None:
    """Regression: a rotation during a run lost all its events (found by the testbed)."""
    log = tmp_path / "tetragon.log"
    log.write_text("before\n")
    cur = tetragon.log_cursor(LocalShell(), log)
    with log.open("a") as f:
        f.write("sensor\n")
    _rotate(log, "2026-11-17T20-33-14.559")
    log.write_text("poc\n")
    assert tetragon.read_since(LocalShell(), cur) == "sensor\npoc\n"


def test_read_since_survives_two_rotations(tmp_path: Path) -> None:
    log = tmp_path / "tetragon.log"
    log.write_text("old\n")
    cur = tetragon.log_cursor(LocalShell(), log)
    with log.open("a") as f:
        f.write("a\n")
    _rotate(log, "2026-11-17T20-00-00.000")
    log.write_text("b\n")
    _rotate(log, "2026-11-17T20-30-00.000")
    log.write_text("c\n")
    (tmp_path / "tetragon-2026-11-17T19-00-00.000.log").write_text("ancient\n")
    assert tetragon.read_since(LocalShell(), cur) == "a\nb\nc\n"
