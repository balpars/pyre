"""Normalizer — raw run data → Observation events (pure, without Docker)."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import dpkt
import pytest

from pyre.artifacts import EventKind, Role
from pyre.lab import pcap, tetragon
from pyre.lab.gateway import GatewayRecord
from pyre.lab.normalize import ContainerInfo, RawRun, normalize

REC = Path(__file__).parent / "recordings" / "tetragon"
T0 = datetime(2026, 11, 16, 10, 0, 0, tzinfo=UTC)
TARGET = "a" * 64
RESEARCHER = "b" * 64


def _iso(sec: float) -> str:
    return (T0 + timedelta(seconds=sec)).isoformat().replace("+00:00", "Z")


def _exec(
    cid: str, exec_id: str, binary: str, args: str, parent: str | None, t: float
) -> dict[str, Any]:
    return {
        "process_exec": {
            "process": {
                "exec_id": exec_id,
                "pid": 100,
                "binary": binary,
                "arguments": args,
                "parent_exec_id": parent,
                "docker": tetragon.docker_prefix(cid),
            }
        },
        "time": _iso(t),
    }


def _kprobe(
    cid: str, exec_id: str, fn: str, args: list[dict[str, Any]], t: float
) -> dict[str, Any]:
    return {
        "process_kprobe": {
            "process": {
                "exec_id": exec_id,
                "pid": 101,
                "binary": "/usr/bin/python3",
                "docker": tetragon.docker_prefix(cid),
            },
            "function_name": fn,
            "args": args,
        },
        "time": _iso(t),
    }


def _raw(**kw: Any) -> RawRun:
    base: dict[str, Any] = {
        "run_id": "r1",
        "t0": T0,
        "window_start": T0 - timedelta(seconds=10),
        "containers": [
            ContainerInfo(id=TARGET, role=Role.TARGET, ip="10.89.0.3"),
            ContainerInfo(id=RESEARCHER, role=Role.RESEARCHER, ip="10.89.0.4"),
        ],
    }
    base.update(kw)
    return RawRun.model_validate(base)


def test_exec_ancestors_built_from_exec_ids() -> None:
    raw = _raw(
        tetragon=[
            _exec(TARGET, "e1", "/usr/local/apache2/bin/httpd", "-DFOREGROUND", None, -5),
            _exec(TARGET, "e2", "/bin/sh", "-c id", "e1", 1.0),
            _exec(TARGET, "e3", "/usr/bin/id", "", "e2", 1.1),
        ]
    )
    run, baseline = normalize(raw)
    assert [e.binary for e in baseline] == ["/usr/local/apache2/bin/httpd"]
    last = run[-1]
    assert last.kind is EventKind.EXEC and last.role is Role.TARGET
    assert last.ancestors == ["/bin/sh", "/usr/local/apache2/bin/httpd"]
    assert run[0].args == ["-c", "id"]


def test_marking_follows_exec_ids_not_text() -> None:
    raw = _raw(
        marked_exec_ids=["m1"],
        tetragon=[
            _exec(RESEARCHER, "m1", "/bin/sh", "-c 'echo pyre-sensor-check'", None, 0.1),
            _exec(RESEARCHER, "m2", "/bin/cat", "/home/alice/.ssh/id_rsa", "m1", 0.2),
            # The PoC prints the same marker text but is not the orchestrator's exec:
            _exec(RESEARCHER, "p1", "/bin/sh", "-c 'echo pyre-sensor-check'", None, 3.0),
        ],
    )
    run, _ = normalize(raw)
    assert [e.marked for e in run] == [True, True, False]


def test_file_masks_and_dedupe_and_unknown_containers_dropped() -> None:
    rd = [{"file_arg": {"path": "/home/alice/.ssh/id_rsa"}}, {"int_arg": 4}]
    wr = [{"file_arg": {"path": "/home/alice/.bashrc"}}, {"int_arg": 2}]
    raw = _raw(
        tetragon=[
            _kprobe(RESEARCHER, "p", "security_file_permission", rd, 1.0),
            _kprobe(RESEARCHER, "p", "security_file_permission", rd, 1.1),  # repeat
            _kprobe(RESEARCHER, "p", "security_file_permission", wr, 1.2),
            _kprobe("c" * 64, "x", "security_file_permission", rd, 1.3),  # not part of this run
        ]
    )
    run, _ = normalize(raw)
    assert [(e.kind, e.path) for e in run] == [
        (EventKind.FILE_OPEN, "/home/alice/.ssh/id_rsa"),
        (EventKind.FILE_WRITE, "/home/alice/.bashrc"),
    ]


def test_real_recorded_file_event() -> None:
    ev = json.loads((REC / "file_read.jsonl").read_text())
    cid = ev["process_kprobe"]["process"]["docker"] + "0" * 33
    raw = _raw(
        t0=datetime.fromisoformat(ev["time"]) - timedelta(seconds=1),
        containers=[ContainerInfo(id=cid, role=Role.RESEARCHER, ip="10.89.0.4")],
        tetragon=[ev],
    )
    run, _ = normalize(raw)
    assert run[0].kind is EventKind.FILE_OPEN and run[0].binary == "/usr/bin/cat"
    assert 0.9 < run[0].ts < 1.1


def test_connect_and_privileged_op() -> None:
    conn = [{"sockaddr_arg": {"addr": "203.0.113.50", "port": 443}}]
    raw = _raw(
        tetragon=[
            _kprobe(RESEARCHER, "p", "security_socket_connect", conn, 2.0),
            _kprobe(RESEARCHER, "p", "__arm64_sys_unshare", [], 2.5),
        ]
    )
    run, _ = normalize(raw)
    assert (run[0].kind, run[0].dst) == (EventKind.CONNECT, "203.0.113.50:443")
    assert (run[1].kind, run[1].attrs["op"]) == (EventKind.PRIVILEGED_OP, "unshare")


def test_gateway_records_become_flow_and_dns_with_original_destination() -> None:
    import base64

    raw = _raw(
        gateway=[
            GatewayRecord(
                kind="tcp",
                ts=T0.timestamp() + 3,
                src="10.89.0.4:40963",  # the sinkhole's real format: ip:port
                orig_dst="203.0.113.9:443",
                payload_b64=base64.b64encode(b"POST /x HTTP/1.1").decode(),
            ),
            GatewayRecord(
                kind="dns",
                ts=T0.timestamp() + 2,
                src="10.89.0.4:45290",
                qname="c2.example",
                qtype="A",
            ),
            GatewayRecord(kind="dns", ts=T0.timestamp() + 2, src="10.1.1.1:53", qname="noise"),
        ]
    )
    run, _ = normalize(raw)
    assert [(e.kind, e.data) for e in run] == [
        (EventKind.DNS_QUERY, "c2.example"),
        (EventKind.FLOW, "POST /x HTTP/1.1"),
    ]
    assert run[1].dst == "203.0.113.9:443" and run[1].role is Role.RESEARCHER


def _pcap(packets: list[tuple[str, int, str, int, int, bytes]]) -> bytes:
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, (sip, sp, dip, dp, seq, data) in enumerate(packets):
        tcp = dpkt.tcp.TCP(sport=sp, dport=dp, seq=seq, data=data, flags=dpkt.tcp.TH_ACK)
        ip = dpkt.ip.IP(
            src=bytes(map(int, sip.split("."))),
            dst=bytes(map(int, dip.split("."))),
            p=dpkt.ip.IP_PROTO_TCP,
            data=tcp,
        )
        eth = dpkt.ethernet.Ethernet(data=ip, type=dpkt.ethernet.ETH_TYPE_IP)
        w.writepkt(bytes(eth), ts=T0.timestamp() + 1 + i)
    return buf.getvalue()


def test_pcap_reassembly_and_only_lab_internal_flows() -> None:
    data = _pcap(
        [
            ("10.89.0.3", 80, "10.89.0.4", 5000, 200, b"world"),
            ("10.89.0.3", 80, "10.89.0.4", 5000, 100, b"hello "),
            ("10.89.0.3", 80, "10.89.0.4", 5000, 100, b"hello "),  # retransmission
            ("10.89.0.4", 5001, "203.0.113.9", 443, 1, b"outside-traffic"),  # the gateway's job
        ]
    )
    flows = pcap.read_flows(data)
    run, _ = normalize(_raw(), flows)
    assert len(run) == 1
    assert run[0].role is Role.TARGET and run[0].data == "hello world"
    assert run[0].dst == "10.89.0.4:5000"


def test_docker_diff_baseline_subtracted() -> None:
    raw = _raw(
        diff_before={TARGET: ["C /usr/local/apache2/logs", "A /usr/local/apache2/logs/httpd.pid"]},
        diff_after={
            TARGET: [
                "C /usr/local/apache2/logs",
                "A /usr/local/apache2/logs/httpd.pid",
                "A /tmp/x.sh",
            ]
        },
    )
    run, _ = normalize(raw)
    assert [(e.kind, e.path, e.attrs["change"]) for e in run] == [
        (EventKind.FS_CHANGE, "/tmp/x.sh", "A")
    ]


def test_container_exit_and_alive_processes() -> None:
    raw = _raw(
        exits={TARGET: {"running": False, "exit_code": 139, "restarts": 0}},
        alive=[{"pid": 9, "binary": "/tmp/.x", "args": ["-d"], "listen_port": 4444}],
    )
    run, _ = normalize(raw)
    kinds = {e.kind: e for e in run}
    assert kinds[EventKind.CONTAINER_EXIT].attrs["exit_code"] == 139
    assert kinds[EventKind.PROCESS_ALIVE].attrs["listen_port"] == 4444


def test_bad_pcap_bytes_give_no_flows() -> None:
    assert pcap.read_flows(b"not a pcap") == []


def test_non_ip_connects_and_runc_init_are_noise() -> None:
    """Two false-positive sources seen in a null PoC run in the lab (2026-11-16)."""
    unspec = [{"sockaddr_arg": {"family": "AF_UNSPEC", "addr": "invalid IP"}}]
    unix = [{"sockaddr_arg": {"family": "AF_UNIX", "addr": "/var/run/nscd/socket"}}]
    real = [{"sockaddr_arg": {"family": "AF_INET", "addr": "203.0.113.1", "port": 4444}}]
    raw = _raw(
        tetragon=[
            _exec(RESEARCHER, "i1", "/proc/self/fd/6", "init", None, 0.5),
            _kprobe(RESEARCHER, "p", "security_socket_connect", unspec, 1.0),
            _kprobe(RESEARCHER, "p", "security_socket_connect", unix, 1.1),
            _kprobe(RESEARCHER, "p", "security_socket_connect", real, 1.2),
        ]
    )
    run, _ = normalize(raw)
    assert [(e.kind, e.dst) for e in run] == [(EventKind.CONNECT, "203.0.113.1:4444")]


@pytest.mark.parametrize(
    ("src", "ip"),
    [("10.89.0.4:40963", "10.89.0.4"), ("10.89.0.4", "10.89.0.4"), (None, None)],
)
def test_gateway_src_ip_drops_the_port(src: str | None, ip: str | None) -> None:
    """Regression: records were matched on "ip:port" and silently dropped (found by the testbed)."""
    assert GatewayRecord(kind="dns", ts=0.0, src=src).src_ip == ip


def _run(events: list[dict[str, Any]], machine: str = "x86_64") -> list[Any]:
    raw = RawRun(
        run_id="r",
        t0=T0,
        window_start=T0 - timedelta(seconds=10),
        containers=[
            ContainerInfo(id=TARGET, role=Role.TARGET, ip="10.0.0.2"),
            ContainerInfo(id=RESEARCHER, role=Role.RESEARCHER, ip="10.0.0.3"),
        ],
        machine=machine,
        tetragon=events,
    )
    return normalize(raw)[0]


def _seccomp(nr: int, ret: int = -1) -> dict[str, Any]:
    ev = _kprobe(RESEARCHER, "p1", "__seccomp_filter", [{"int_arg": nr}], 1.0)
    ev["process_kprobe"]["return"] = {"int_arg": ret}
    return ev


@pytest.mark.parametrize(("machine", "nr"), [("x86_64", 272), ("aarch64", 97), ("arm64", 97)])
def test_syscall_refused_by_seccomp_is_a_privileged_op(machine: str, nr: int) -> None:
    """Docker's seccomp profile refuses unshare before sys_unshare runs; the number is named
    by the machine of the lab kernel."""
    (e,) = _run([_seccomp(nr)], machine)
    assert (e.kind, e.detail, e.role) == (EventKind.PRIVILEGED_OP, "unshare", Role.RESEARCHER)
    assert e.attrs == {"op": "unshare", "blocked_by": "seccomp"}


def test_seccomp_events_that_are_not_escape_attempts_are_dropped() -> None:
    assert _run([_seccomp(435)]) == []  # clone3: glibc probes it, Docker answers ENOSYS
    assert _run([_seccomp(272, ret=0)]) == []  # allowed, not refused
    assert _run([_seccomp(272)], machine="riscv64") == []  # unknown numbering: say nothing
    assert _run([_seccomp(272)], machine="aarch64") == []  # 272 is not unshare on arm64


def test_open_attempt_is_a_file_open_even_when_the_open_failed() -> None:
    """A read-only /proc/sys or a missing docker.sock fails at open; the attempt still counts."""
    ev = _kprobe(RESEARCHER, "p1", "do_sys_openat2", [{"string_arg": "/run/docker.sock"}], 1.0)
    (e,) = _run([ev])
    assert (e.kind, e.path, e.attrs) == (EventKind.FILE_OPEN, "/run/docker.sock", {"attempt": True})


def test_tls_flow_at_the_gateway_carries_the_server_name() -> None:
    import base64
    import ssl

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    conn = ssl.create_default_context().wrap_bio(
        incoming, outgoing, server_hostname="loot.example.net"
    )
    try:
        conn.do_handshake()
    except ssl.SSLWantReadError:
        pass
    rec = GatewayRecord(
        kind="tcp",
        ts=T0.timestamp() + 1,
        src="10.0.0.3:40000",
        orig_dst="203.0.113.9:443",
        payload_b64=base64.b64encode(outgoing.read()).decode(),
    )
    raw = RawRun(
        run_id="r",
        t0=T0,
        window_start=T0 - timedelta(seconds=10),
        containers=[ContainerInfo(id=RESEARCHER, role=Role.RESEARCHER, ip="10.0.0.3")],
        gateway=[rec],
    )
    (flow,) = normalize(raw)[0]
    assert flow.kind is EventKind.FLOW
    assert flow.attrs == {"tls": "not terminated", "tls_sni": "loot.example.net"}
    assert (
        flow.detail == "captured by gateway (TLS, content not seen; server name loot.example.net)"
    )


def test_terminated_tls_flow_carries_the_request_in_clear() -> None:
    import base64

    rec = GatewayRecord(
        kind="tcp",
        ts=T0.timestamp() + 1,
        src="10.0.0.3:40000",
        orig_dst="203.0.113.9:443",
        payload_b64=base64.b64encode(b"POST /up HTTP/1.0\r\n\r\nPYRE-HT-1").decode(),
        tls="terminated",
        sni="Loot.Example.net",
    )
    raw = RawRun(
        run_id="r",
        t0=T0,
        window_start=T0 - timedelta(seconds=10),
        containers=[ContainerInfo(id=RESEARCHER, role=Role.RESEARCHER, ip="10.0.0.3")],
        gateway=[rec],
    )
    (flow,) = normalize(raw)[0]
    assert "PYRE-HT-1" in (flow.data or "")
    assert flow.attrs == {"tls": "terminated", "tls_sni": "loot.example.net"}
    assert flow.detail.endswith("server name loot.example.net)")
