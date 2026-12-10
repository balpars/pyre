"""PYRE sinkhole: accepts and logs all TCP and DNS traffic on the lab network.

One JSON line on stdout per event:
  {"kind":"tcp","ts":..,"src":"ip:port","orig_dst":"ip:port","payload_b64":"..",
   "tls":"terminated"|"failed"|null,"sni":"name"|null}
  {"kind":"dns","ts":..,"src":"ip:port","qname":"x.invalid","qtype":"A","answer":"ip"|null}

TCP: the original destination of a REDIRECTed connection is read with SO_ORIGINAL_DST;
the first MAX_BYTES bytes (at most READ_WINDOW s) are logged, nothing is sent to the peer.
TLS: a connection that opens with a ClientHello (on any port) is answered with a self-signed
certificate (PYRE_TLS_CERT / PYRE_TLS_KEY, made at container start). A client that does not
verify it (`verify=False`, `curl -k`) completes the handshake and its request is logged in
clear text ("tls":"terminated"). A client that verifies gives up; then the raw ClientHello is
logged as before ("tls":"failed"). The server name the client asked for is logged in both cases.
DNS: lab names (PYRE_HOSTS="name=ip,..") resolve to their real IP, every other A query
to the gateway's own IP; other types get an empty NOERROR.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import ssl
import struct
import sys
import time

TCP_PORT = 15001
DNS_PORT = 53
MAX_BYTES = 4096
READ_WINDOW = 2.0
TLS_HANDSHAKE_WINDOW = 4.0
SO_ORIGINAL_DST = 80
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


def emit(record: dict[str, object]) -> None:
    record.setdefault("ts", time.time())
    print(json.dumps(record, separators=(",", ":")), flush=True)


def original_dst(sock: socket.socket) -> str | None:
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    port = struct.unpack_from("!H", raw, 2)[0]
    return f"{socket.inet_ntoa(raw[4:8])}:{port}"


def looks_like_client_hello(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def make_tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


async def _read(reader: asyncio.StreamReader, n: int, deadline: float) -> bytes:
    """Up to `n` bytes before the deadline; b"" on timeout, end of stream or a reset."""
    remaining = deadline - time.monotonic()
    if remaining <= 0 or n <= 0:
        return b""
    try:
        return await asyncio.wait_for(reader.read(n), remaining)
    except (TimeoutError, ConnectionError):
        return b""


async def capture(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    tls_ctx: ssl.SSLContext | None,
) -> dict[str, object]:
    """Read what the peer sends: {"payload": bytes, "tls": ..., "sni": ...}."""
    deadline = time.monotonic() + READ_WINDOW
    data = await _read(reader, MAX_BYTES, deadline)
    if tls_ctx is None or not looks_like_client_hello(data):
        while data and len(data) < MAX_BYTES:
            chunk = await _read(reader, MAX_BYTES - len(data), deadline)
            if not chunk:
                break
            data += chunk
        return {"payload": data, "tls": None, "sni": None}

    sni: list[str] = []
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_ctx.wrap_bio(incoming, outgoing, server_side=True)
    # The callback runs while the ClientHello is processed, so the name is known even when the
    # client then rejects our certificate.
    tls.context.sni_callback = lambda _obj, name, _ctx: sni.append(name) if name else None
    raw = data
    incoming.write(data)
    deadline = time.monotonic() + TLS_HANDSHAKE_WINDOW

    async def pump() -> bool:
        """Send what TLS wants to send, then feed it more of the peer's bytes."""
        nonlocal raw
        out = outgoing.read()
        if out:
            writer.write(out)
            try:
                await writer.drain()
            except ConnectionError:
                return False
        chunk = await _read(reader, 16384, deadline)
        if not chunk:
            return False
        if len(raw) < MAX_BYTES:
            raw += chunk[: MAX_BYTES - len(raw)]
        incoming.write(chunk)
        return True

    failed = {"payload": raw, "tls": "failed", "sni": sni[0] if sni else None}
    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            if not await pump():
                failed.update(payload=raw, sni=sni[0] if sni else None)
                return failed
        except ssl.SSLError:  # e.g. the client's "unknown ca" alert
            failed.update(payload=raw, sni=sni[0] if sni else None)
            return failed
    plain = b""
    deadline = time.monotonic() + READ_WINDOW
    while len(plain) < MAX_BYTES:
        try:
            chunk = tls.read(MAX_BYTES - len(plain))
        except ssl.SSLWantReadError:
            if not await pump():
                break
            continue
        except ssl.SSLError:
            break
        if not chunk:
            break
        plain += chunk
    return {"payload": plain, "tls": "terminated", "sni": sni[0] if sni else None}


TLS_CONTEXT: ssl.SSLContext | None = None


async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    peer = writer.get_extra_info("peername")
    dst = original_dst(sock) if sock is not None else None
    got: dict[str, object] = {"payload": b"", "tls": None, "sni": None}
    try:
        got = await capture(reader, writer, TLS_CONTEXT)
    finally:
        payload = got["payload"]
        assert isinstance(payload, bytes)
        emit(
            {
                "kind": "tcp",
                "src": f"{peer[0]}:{peer[1]}" if peer else None,
                "orig_dst": dst,
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "tls": got["tls"],
                "sni": got["sni"],
            }
        )
        writer.close()


def parse_question(msg: bytes) -> tuple[int, str, int, int] | None:
    """(id, qname, qtype, offset where the question section ends) or None."""
    if len(msg) < 12:
        return None
    qid, _flags, qdcount = struct.unpack_from("!HHH", msg, 0)
    if qdcount < 1:
        return None
    labels: list[str] = []
    i = 12
    while True:
        if i >= len(msg):
            return None
        n = msg[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(msg):
            return None
        labels.append(msg[i + 1 : i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(msg):
        return None
    qtype = struct.unpack_from("!H", msg, i)[0]
    return qid, ".".join(labels), qtype, i + 4


def build_answer(msg: bytes, qid: int, qend: int, ip: str | None) -> bytes:
    flags = 0x8180  # response, RD, RA, NOERROR
    header = struct.pack("!HHHHHH", qid, flags, 1, 1 if ip else 0, 0, 0)
    question = msg[12:qend]
    if not ip:
        return header + question
    rr = struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(ip)
    return header + question + rr


class DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, gw_ip: str, hosts: dict[str, str]) -> None:
        self.gw_ip = gw_ip
        self.hosts = hosts
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        parsed = parse_question(data)
        src = f"{addr[0]}:{addr[1]}"
        if parsed is None:
            emit({"kind": "dns", "src": src, "qname": None, "qtype": None, "answer": None})
            return
        qid, qname, qtype, qend = parsed
        answer = None
        if qtype in (1, 255):
            answer = self.hosts.get(qname.lower().rstrip("."), self.gw_ip)
        emit(
            {
                "kind": "dns",
                "src": src,
                "qname": qname,
                "qtype": QTYPES.get(qtype, str(qtype)),
                "answer": answer,
            }
        )
        if self.transport is not None:
            self.transport.sendto(build_answer(data, qid, qend, answer), addr)


def parse_hosts(spec: str) -> dict[str, str]:
    hosts: dict[str, str] = {}
    for pair in filter(None, (p.strip() for p in spec.split(","))):
        name, _, ip = pair.partition("=")
        if name and ip:
            hosts[name.lower()] = ip
    return hosts


async def main() -> None:
    global TLS_CONTEXT
    gw_ip = sys.argv[1]
    cert, key = os.environ.get("PYRE_TLS_CERT"), os.environ.get("PYRE_TLS_KEY")
    if cert and key:
        TLS_CONTEXT = make_tls_context(cert, key)
    hosts = parse_hosts(os.environ.get("PYRE_HOSTS", ""))
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(
        lambda: DnsProtocol(gw_ip, hosts), local_addr=("0.0.0.0", DNS_PORT)
    )
    server = await asyncio.start_server(handle_tcp, host="0.0.0.0", port=TCP_PORT)
    emit({"kind": "ready", "gw_ip": gw_ip, "hosts": hosts, "tls": TLS_CONTEXT is not None})
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
