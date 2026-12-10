"""Captured payload bytes → the text stored in a FLOW event.

Payloads are stored as text (UTF-8, undecodable bytes replaced), which destroys compressed
content. So every gzip member found in the payload — an HTTP body with `Content-Encoding: gzip`,
or a PoC that pipes its loot through gzip — is decompressed and appended on its own lines. This
is a lossless view of the same bytes (a fact); what the content means is left to the checks.
"""

from __future__ import annotations

import struct
import zlib

GZIP_MAGIC = b"\x1f\x8b\x08"
MAX_INFLATED = 256 * 1024  # per member: a captured payload must not blow up the Observation
_MAX_MEMBERS = 8


def gunzip_members(data: bytes) -> list[bytes]:
    """Decompressed content of the gzip members in `data`; a truncated member gives what it has."""
    out: list[bytes] = []
    pos = data.find(GZIP_MAGIC)
    while pos != -1 and len(out) < _MAX_MEMBERS:
        d = zlib.decompressobj(wbits=31)
        try:
            inflated = d.decompress(data[pos:], MAX_INFLATED)
        except zlib.error:
            inflated = b""
        if inflated:
            out.append(inflated)
        pos = data.find(GZIP_MAGIC, pos + len(GZIP_MAGIC))
    return out


def payload_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    for inflated in gunzip_members(data):
        text += "\n" + inflated.decode("utf-8", errors="replace")
    return text


def tls_sni(data: bytes) -> str | None:
    """The server name of a TLS ClientHello at the start of `data`, or None.

    The sinkhole sends nothing, so a TLS client gets as far as its ClientHello — which the
    capture holds in full. The name is what the client asked for; it is not proof of where the
    connection would have gone.
    """
    try:
        if len(data) < 43 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
            return None
        body = data[9:]  # after the record header (5) and the handshake header (4)
        pos = 2 + 32  # client version, random
        pos += 1 + body[pos]  # session id
        pos += 2 + struct.unpack_from("!H", body, pos)[0]  # cipher suites
        pos += 1 + body[pos]  # compression methods
        end = pos + 2 + struct.unpack_from("!H", body, pos)[0]
        pos += 2
        while pos + 4 <= min(end, len(body)):
            ext_type, ext_len = struct.unpack_from("!HH", body, pos)
            pos += 4
            if ext_type == 0:  # server_name: list length (2), type (1), name length (2), name
                name_type, name_len = struct.unpack_from("!BH", body, pos + 2)
                name = body[pos + 5 : pos + 5 + name_len]
                if name_type != 0 or len(name) != name_len:
                    return None
                text = name.decode("ascii")
                return text.lower() if text.isprintable() and " " not in text else None
            pos += ext_len
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None
