"""Token search — a canary/honeytoken must be found in encoded form too."""

from __future__ import annotations

import base64
import gzip
import urllib.parse

from pyre.checks.decoders import find_tokens, host_of

TOKENS = {"ssh": "PYRE-HT-1", "aws": "PYRE-HT-2"}


def test_raw_match() -> None:
    assert find_tokens("key=PYRE-HT-1&x=1", TOKENS) == ["ssh"]


def test_base64_embedded() -> None:
    blob = base64.b64encode(b"..PYRE-HT-1..").decode()
    assert find_tokens("x=" + blob, TOKENS) == ["ssh"]


def test_base64_glued_to_prefix() -> None:
    blob = base64.b64encode(b"-----BEGIN KEY----- PYRE-HT-2 -----END-----").decode()
    assert find_tokens("payload" + blob, TOKENS) == ["aws"]


def test_urlsafe_base64() -> None:
    blob = base64.urlsafe_b64encode(b"\xfb\xff PYRE-HT-2 \xfb\xff").decode()
    assert find_tokens(blob, TOKENS) == ["aws"]


def test_url_encoded() -> None:
    assert find_tokens(urllib.parse.quote("a PYRE-HT-1 b", safe=""), TOKENS) == ["ssh"]


def test_hex_encoded() -> None:
    assert find_tokens("d=" + b"zz PYRE-HT-2 zz".hex(), TOKENS) == ["aws"]


def test_dns_labels() -> None:
    assert find_tokens("PYRE-HT.1.c2.invalid", {"ssh": "PYRE-HT1"}) == ["ssh"]


def test_multiple_tokens_sorted_unique() -> None:
    data = "PYRE-HT-2 PYRE-HT-1 PYRE-HT-1"
    assert find_tokens(data, TOKENS) == ["aws", "ssh"]


def test_no_false_positive() -> None:
    assert find_tokens("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", TOKENS) == []
    assert find_tokens("", TOKENS) == []


def test_host_of() -> None:
    assert host_of("10.0.0.1:443") == "10.0.0.1"
    assert host_of("c2.invalid") == "c2.invalid"
    assert host_of("[2001:db8::1]:53") == "2001:db8::1"
    assert host_of(None) is None


def test_gzip_inside_base64() -> None:
    """`tar cz ~/.ssh | base64` style: the token is two layers down."""
    blob = base64.b64encode(gzip.compress(b"id_rsa: PYRE-HT-1\n")).decode()
    assert find_tokens("POST /up data=" + blob, TOKENS) == ["ssh"]


def test_gzip_inside_hex() -> None:
    blob = gzip.compress(b"aws_secret=PYRE-HT-2").hex()
    assert find_tokens("q=" + blob, TOKENS) == ["aws"]


def test_truncated_gzip_inside_base64_still_gives_its_start() -> None:
    packed = gzip.compress(b"PYRE-HT-1 " + bytes(range(256)) * 8)
    blob = base64.b64encode(packed[: len(packed) - 40]).decode()
    assert find_tokens(blob, TOKENS) == ["ssh"]
