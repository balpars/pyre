"""Captured payload bytes → FLOW text: gzip members are decompressed, nothing else changes."""

from __future__ import annotations

import gzip
import ssl

from pyre.lab.content import MAX_INFLATED, gunzip_members, payload_text, tls_sni


def test_plain_payload_is_unchanged() -> None:
    assert payload_text(b"GET / HTTP/1.1\r\n\r\n") == "GET / HTTP/1.1\r\n\r\n"
    assert gunzip_members(b"no gzip here \x1f\x8b") == []


def test_gzip_http_body_is_appended_as_text() -> None:
    body = gzip.compress(b"secret=PYRE-CANARY-1")
    payload = b"POST /x HTTP/1.1\r\nContent-Encoding: gzip\r\n\r\n" + body
    text = payload_text(payload)
    assert text.startswith("POST /x HTTP/1.1")
    assert text.endswith("\nsecret=PYRE-CANARY-1")


def test_truncated_member_gives_what_it_has() -> None:
    packed = gzip.compress(b"PYRE-CANARY-1 " + bytes(range(256)) * 16)
    (inflated,) = gunzip_members(packed[: len(packed) // 2])
    assert inflated.startswith(b"PYRE-CANARY-1 ")


def test_two_members_and_garbage_between() -> None:
    data = gzip.compress(b"one") + b"\x00junk\x1f\x8b\x08junk" + gzip.compress(b"two")
    assert gunzip_members(data) == [b"one", b"two"]


def test_inflated_size_is_capped() -> None:
    bomb = gzip.compress(b"\x00" * (MAX_INFLATED * 20))
    (inflated,) = gunzip_members(bomb)
    assert len(inflated) == MAX_INFLATED


def _client_hello(server_name: str | None) -> bytes:
    """A real ClientHello, produced by the TLS stack without any network."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = ctx.wrap_bio(incoming, outgoing, server_hostname=server_name)
    try:
        conn.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def test_server_name_is_read_from_a_real_client_hello() -> None:
    assert tls_sni(_client_hello("Collab.Example.org")) == "collab.example.org"


def test_no_server_name_for_anything_else() -> None:
    hello = _client_hello("collab.example.org")
    assert tls_sni(_client_hello(None)) is None  # a hello without the extension
    assert tls_sni(b"GET / HTTP/1.1\r\nHost: collab.example.org\r\n\r\n") is None
    assert tls_sni(b"") is None
    assert tls_sni(hello[:60]) is None  # cut off before the extensions
    for cut in range(0, len(hello), 7):  # never raises on a truncated hello
        tls_sni(hello[:cut])
