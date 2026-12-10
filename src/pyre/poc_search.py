"""PoC search — metadata ONLY (GitHub repo search, Exploit-DB index).

This module downloads no PoC code. GitHub gives the repo name, stars, language,
description; Exploit-DB gives the row in its index file (files_exploits.csv). PoC
contents are downloaded only into the quarantine in the lab VM (lab/quarantine.py),
never onto the Mac.

Star and fork counts are for measurement only; they do not go into the verdict (a
popular PoC being trojanized is exactly the case PYRE is looking for).
"""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from . import net
from .context import normalize_cve

GITHUB_SEARCH = (
    "https://api.github.com/search/repositories?q={cve}&sort=stars&order=desc"
    "&per_page=100&page={page}"
)
EXPLOITDB_INDEX = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
_MAX_PAGES = 3


class PocCandidate(BaseModel):
    id: str  # "gh:owner/repo" or "edb:50383"
    source: Literal["github", "exploitdb"]
    url: str
    name: str
    description: str = ""
    stars: int | None = None
    forks: int | None = None
    language: str | None = None
    size_kb: int | None = None
    updated_at: str | None = None
    archived: bool = False
    exploitdb_file: str | None = None  # path in the index (e.g. exploits/multiple/webapps/50383.sh)
    related_cves: list[str] = Field(default_factory=list)  # Exploit-DB 'codes'


class SearchResult(BaseModel):
    cve_id: str
    candidates: list[PocCandidate] = Field(default_factory=list)
    sources: dict[str, str] = Field(default_factory=dict)  # source -> "ok" | error
    searched_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _gh_headers() -> dict[str, str]:
    tok = os.environ.get("GITHUB_TOKEN")
    return {"Authorization": f"Bearer {tok}"} if tok else {}


def search_github(cve: str, fetcher: net.Fetcher) -> list[PocCandidate]:
    out: list[PocCandidate] = []
    for page in range(1, _MAX_PAGES + 1):
        data = net.get_json(
            fetcher,
            GITHUB_SEARCH.format(cve=cve, page=page),
            source="github",
            headers=_gh_headers(),
        )
        items = data.get("items") or []
        for it in items:
            if it.get("fork"):
                continue  # fork copies repeat the same candidate as the main repo
            out.append(
                PocCandidate(
                    id=f"gh:{it['full_name']}",
                    source="github",
                    url=it["html_url"],
                    name=it["full_name"],
                    description=(it.get("description") or "")[:300],
                    stars=it.get("stargazers_count"),
                    forks=it.get("forks_count"),
                    language=it.get("language"),
                    size_kb=it.get("size"),
                    updated_at=it.get("pushed_at"),
                    archived=bool(it.get("archived")),
                )
            )
        total = int(data.get("total_count", 0))
        if len(items) < 100 or page * 100 >= total:
            break
    return out


def search_exploitdb(cve: str, fetcher: net.Fetcher) -> list[PocCandidate]:
    text = fetcher.get_text(EXPLOITDB_INDEX, source="exploitdb")
    out: list[PocCandidate] = []
    for row in csv.DictReader(io.StringIO(text)):
        codes = [c.strip().upper() for c in (row.get("codes") or "").split(";") if c.strip()]
        if cve not in codes:
            continue
        ext = (row.get("file") or "").rsplit(".", 1)[-1]
        out.append(
            PocCandidate(
                id=f"edb:{row['id']}",
                source="exploitdb",
                url=f"https://www.exploit-db.com/exploits/{row['id']}",
                name=f"EDB-{row['id']}",
                description=(row.get("description") or "")[:300],
                language={
                    "py": "Python",
                    "sh": "Shell",
                    "rb": "Ruby",
                    "go": "Go",
                    "java": "Java",
                    "c": "C",
                    "pl": "Perl",
                    "js": "JavaScript",
                }.get(ext),
                updated_at=row.get("date_updated") or row.get("date_published"),
                exploitdb_file=row.get("file"),
                related_cves=[c for c in codes if c.startswith("CVE-") and c != cve],
            )
        )
    return out


def search(cve_id: str, fetcher: net.Fetcher) -> SearchResult:
    cve = normalize_cve(cve_id)
    res = SearchResult(cve_id=cve)
    for name, fn in (("github", search_github), ("exploitdb", search_exploitdb)):
        try:
            res.candidates.extend(fn(cve, fetcher))
            res.sources[name] = "ok"
        except net.FetchError as exc:
            res.sources[name] = f"error: {exc}"
    seen: set[str] = set()
    uniq = []
    for c in res.candidates:
        if c.id not in seen:
            seen.add(c.id)
            uniq.append(c)
    res.candidates = sorted(uniq, key=lambda c: (c.source != "exploitdb", -(c.stars or 0)))
    return res


# --------------------------------------------------------------- selection


class Selection(BaseModel):
    cve_id: str
    mode: Literal["manual", "auto"]
    ids: list[str]
    filters: dict[str, str | int] = Field(default_factory=dict)
    selected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def auto_select(
    result: SearchResult,
    *,
    max_count: int = 10,
    min_stars: int = 0,
    languages: list[str] | None = None,
    include_archived: bool = False,
) -> list[str]:
    """Autonomous mode: candidates matching the filters; Exploit-DB entries (no stars) included."""
    langs = {lang.lower() for lang in languages} if languages else None
    picked = []
    for c in result.candidates:
        if c.archived and not include_archived:
            continue
        if c.source == "github" and (c.stars or 0) < min_stars:
            continue
        if langs is not None and (c.language or "").lower() not in langs:
            continue
        picked.append(c.id)
        if len(picked) >= max_count:
            break
    return picked


def selections_dir() -> Path:
    return net.default_cache_dir() / "selections"


def save_selection(sel: Selection, root: Path | None = None) -> Path:
    d = root or selections_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{sel.cve_id.lower()}.json"
    path.write_text(sel.model_dump_json(indent=1), encoding="utf-8")
    return path


def load_selection(cve_id: str, root: Path | None = None) -> Selection | None:
    path = (root or selections_dir()) / f"{normalize_cve(cve_id).lower()}.json"
    try:
        return Selection.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None
