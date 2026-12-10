"""PoC Collector — collects PoC + CVE metadata.

STUB (Phase 1): in mock mode, builds the PoC from the fixture.
TODO (Phase 2): GitHub/ExploitDB/Metasploit scanning, dedup, clustering, source download.
Provenance (stars/forks) is collected but only for measurement; it is not used in the verdict.
"""

from __future__ import annotations

from ._fixtures import load_fixture
from .artifacts import PoC
from .errors import NotReadyError


def fetch(cve_id: str, *, mock: bool = False) -> PoC:
    if not mock:
        raise NotReadyError(
            "A live run takes its PoC in the lab (`pyre run --poc <dir>` or `--sample`). Use `--mock` here."
        )
    raw = load_fixture(cve_id)["poc"]
    return PoC(cve_id=cve_id, **raw)
