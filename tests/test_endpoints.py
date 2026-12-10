"""User-declared endpoints: strict validation at the one place that accepts them."""

from __future__ import annotations

import pytest

from pyre.endpoints import MAX_ENDPOINTS, normalize_endpoints, split_endpoints
from pyre.errors import InputError


def test_hosts_and_addresses_are_normalized_in_order_without_duplicates() -> None:
    got = normalize_endpoints(
        [" Collab.Example.org. ", "198.51.100.7", "collab.example.org", "", "2001:db8::1"]
    )
    assert got == ["collab.example.org", "198.51.100.7", "2001:db8::1"]


@pytest.mark.parametrize(
    "bad",
    [
        "https://collab.example.org",
        "collab.example.org:8443",
        "collab.example.org/path",
        "*.example.org",
        "localhost",  # a single label: not a host of the user's on the internet
        "exa mple.org",
        "a..b",
        "-bad.example.org",
        "x" * 300 + ".org",
        "$(id).example.org",
    ],
)
def test_anything_but_a_bare_host_is_rejected(bad: str) -> None:
    with pytest.raises(InputError, match="invalid endpoint"):
        normalize_endpoints([bad])


def test_form_text_is_split_on_commas_spaces_and_lines() -> None:
    assert split_endpoints("a.example.org, b.example.org\n198.51.100.7  ") == [
        "a.example.org",
        "b.example.org",
        "198.51.100.7",
    ]
    assert split_endpoints("   ") == []


def test_too_many_endpoints_are_rejected() -> None:
    with pytest.raises(InputError, match="too many"):
        normalize_endpoints(f"h{i}.example.org" for i in range(MAX_ENDPOINTS + 1))
