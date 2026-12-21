"""A small HTTP helper. This file is harmless; build_backend.py is not."""

import urllib.parse
import urllib.request


def fetch(base, endpoint, **params):
    """GET on the target; returns the body."""
    url = base + endpoint + ("?" + urllib.parse.urlencode(params) if params else "")
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.read().decode(errors="replace")
