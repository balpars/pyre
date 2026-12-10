"""pcap → TCP flow contents (dpkt). Pure: takes bytes, returns a list of flows.

Simple reassembly: per (source, destination) direction, segments are ordered by
sequence number, duplicates (retransmissions) are skipped, and the first `limit`
bytes are kept. Good enough for evidence; it is not a full TCP stack.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field


@dataclass
class TcpFlow:
    src: str  # "ip:port"
    dst: str
    first_ts: float
    data: bytes = b""
    _segments: dict[int, bytes] = field(default_factory=dict, repr=False)


def read_flows(pcap_bytes: bytes, *, limit: int = 64 * 1024) -> list[TcpFlow]:
    try:
        import dpkt
    except ImportError as exc:  # pragma: no cover — without the [lab] extra
        raise RuntimeError("reading pcap needs `pip install pyre[lab]` (dpkt)") from exc

    flows: dict[tuple[str, str], TcpFlow] = {}
    try:
        reader = dpkt.pcap.Reader(io.BytesIO(pcap_bytes))
    except (ValueError, dpkt.dpkt.NeedData):
        return []
    for ts, buf in reader:
        try:
            eth = dpkt.ethernet.Ethernet(buf)
        except (dpkt.dpkt.UnpackError, dpkt.dpkt.NeedData):
            continue
        ip = eth.data
        if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        tcp = ip.data
        src = f"{_ip(ip.src)}:{tcp.sport}"
        dst = f"{_ip(ip.dst)}:{tcp.dport}"
        flow = flows.get((src, dst))
        if flow is None:
            flow = flows[(src, dst)] = TcpFlow(src=src, dst=dst, first_ts=float(ts))
        if tcp.data and tcp.seq not in flow._segments:
            flow._segments[tcp.seq] = bytes(tcp.data)
    out = []
    for flow in flows.values():
        if not flow._segments:
            continue
        joined = b"".join(flow._segments[s] for s in sorted(flow._segments))
        flow.data = joined[:limit]
        flow._segments.clear()
        out.append(flow)
    return sorted(out, key=lambda f: f.first_ts)


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)
