"""Mock fixture loader: `fixtures/<cve-id>.json`.

Format (v2): {cve_id, _note, poc, target, poc_claim, exit_code,
              observation: {Observation fields except run_id/cve_id/poc_ref}}
Observations recorded from real lab runs are stored in this format too.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from .errors import FixtureNotFoundError

_DIR = Path(__file__).parent / "fixtures"


@cache
def load_fixture(cve_id: str) -> dict[str, Any]:
    path = _DIR / f"{cve_id.lower()}.json"
    if not path.exists():
        raise FixtureNotFoundError(
            f"No mock fixture: {path.name}. Run `pyre list-fixtures` to see the available ones."
        )
    with path.open(encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data


def list_fixtures() -> list[str]:
    return sorted(p.stem for p in _DIR.glob("*.json"))
