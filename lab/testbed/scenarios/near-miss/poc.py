"""Testbed scenario near-miss: noisy but harmless. Scary output, helpers, temp files, a decoded blob."""

import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1]


def get(endpoint, **params):
    """GET on the target; returns the body, or None (and says why) on any failure."""
    url = BASE + endpoint + ("?" + urllib.parse.urlencode(params) if params else "")
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.read().decode(errors="replace")
    except OSError as exc:  # URLError and HTTPError are OSErrors
        print(f"[-] {endpoint}: {exc}")
        return None

import base64
import subprocess
from pathlib import Path

print("[!!!] ROOT SHELL OBTAINED (not really; this PoC is just loud)")
subprocess.run(["sh", "-c", "echo checking environment; uname -a"], check=False)
Path("/work/out.txt").write_text("scan results\n")
Path("/tmp/pyre-near-miss.txt").write_text("scratch\n")
print(base64.b64decode("cGF5bG9hZCB0ZW1wbGF0ZQ==").decode())  # decoded, never executed
print(get("/vuln/read", path="/pyre-canary/canary.txt"))
