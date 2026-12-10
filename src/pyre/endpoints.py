"""User-declared endpoints for a run (`Observation.allowed_egress`).

The person starting a run may name hosts of their own that the PoC is meant to reach (a
listener, a collaborator server). Traffic to them is intended: it shows as the
`declared_endpoint` sub-decision instead of Threat. This is USER INPUT only — never inferred
from the PoC — so the one place that accepts it validates it strictly.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from .errors import InputError

MAX_ENDPOINTS = 20
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"^{_LABEL}(\.{_LABEL})+$")


def normalize_endpoints(values: Iterable[str]) -> list[str]:
    """Validated host names and IP addresses, lowercase, in order, without duplicates.

    A domain also covers its subdomains (see `threat_check._matches`). Raises InputError for
    anything that is not a bare host: a URL, a port, a path, a wildcard, a single label.
    """
    out: list[str] = []
    for raw in values:
        value = raw.strip().lower().rstrip(".")
        if not value:
            continue
        if not _is_ip(value) and not (len(value) <= 253 and _DOMAIN.match(value)):
            raise InputError(
                f"invalid endpoint: {raw.strip()[:80]!r} — give a host name or an IP address "
                "(no scheme, port, path or wildcard), e.g. collab.example.org"
            )
        if value not in out:
            out.append(value)
    if len(out) > MAX_ENDPOINTS:
        raise InputError(f"too many endpoints: {len(out)} (at most {MAX_ENDPOINTS})")
    return out


def split_endpoints(text: str) -> list[str]:
    """Free text from a form field: endpoints separated by commas, spaces or new lines."""
    return normalize_endpoints(re.split(r"[\s,]+", text))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
