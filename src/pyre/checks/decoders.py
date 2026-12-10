"""Token search: find a canary/honeytoken in raw or encoded form.

Exfiltration is rarely plain text. Formats supported here: raw, URL-encoded,
base64 (standard + urlsafe), hex, a name split into DNS labels, and gzip inside
base64 or hex (`gzip | base64` is the usual way to ship loot). Raw gzip on the wire is
decompressed earlier, when the capture becomes text (`lab/content.py`).
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
import zlib
from collections.abc import Iterator, Mapping

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{12,}")


def find_tokens(data: str, tokens: Mapping[str, str]) -> list[str]:
    """Return the KEYS of the tokens seen in `data`, sorted and without duplicates."""
    if not data or not tokens:
        return []
    views = list(_views(data))
    return sorted(
        name for name, token in tokens.items() if token and any(token in v for v in views)
    )


def host_of(dst: str | None) -> str | None:
    """`"host:port"` → `"host"`; `"[v6]:port"` → `"v6"`; unchanged if there is no port."""
    if dst is None:
        return None
    if dst.startswith("["):
        return dst[1:].split("]", 1)[0]
    host, sep, port = dst.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host
    return dst


def _views(data: str) -> Iterator[str]:
    """Searchable views of the same data."""
    yield data
    unquoted = urllib.parse.unquote_plus(data)
    if unquoted != data:
        yield unquoted
    yield data.replace(".", "")  # token split into DNS labels
    for run in _B64_RUN.findall(data):
        yield from _b64_views(run)
    for run in _HEX_RUN.findall(data):
        yield from _hex_views(run)


def _b64_views(run: str) -> Iterator[str]:
    body = run.rstrip("=")
    # A prefix may be glued on ("payload<b64>") — shift by 0..3 chars to realign.
    for offset in range(4):
        chunk = body[offset:]
        if len(chunk) < 8:
            break
        padded = chunk + "=" * (-len(chunk) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decode(padded)
            except (binascii.Error, ValueError):
                continue
            yield from _decoded_views(raw)


def _hex_views(run: str) -> Iterator[str]:
    for offset in (0, 1):
        chunk = run[offset:]
        chunk = chunk[: len(chunk) - len(chunk) % 2]
        try:
            raw = bytes.fromhex(chunk)
        except ValueError:
            continue
        yield from _decoded_views(raw)


_GZIP_MAGIC = b"\x1f\x8b\x08"
_MAX_INFLATED = 256 * 1024


def _decoded_views(raw: bytes) -> Iterator[str]:
    """The decoded bytes, and one layer further when they are a gzip stream."""
    yield raw.decode("latin-1")
    pos = raw.find(_GZIP_MAGIC)
    if pos == -1:
        return
    try:
        inflated = zlib.decompressobj(wbits=31).decompress(raw[pos:], _MAX_INFLATED)
    except zlib.error:
        return
    if inflated:
        yield inflated.decode("latin-1")
