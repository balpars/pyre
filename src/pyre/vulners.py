"""Vulners as an optional PoC search source, with the user's own (free) API key.

GitHub and Exploit-DB need no account and stay the default. Vulners indexes more places (Packet
Storm, Metasploit, KittySploit, Gitee and others) and is asked only when the user connected it: one request
per CVE, with nothing in it but the CVE id. Only metadata fields are requested, never
`sourceData` (the exploit code itself) or `description` (which can quote it).

The key comes from $VULNERS_API_KEY or from a file only the user can read
(`~/.config/pyre/vulners.key`, written by the PoC page). It is sent in a header to vulners.com and
nowhere else: not cached, not logged, never shown again.

API: https://docs.vulners.com/docs/api/search/ (`POST /api/v3/search/lucene/`, header `X-Api-Key`).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

from . import net
from .errors import InputError

SEARCH_URL = "https://vulners.com/api/v3/search/lucene/"
PAGE_SIZE = 100  # the most one request returns; one request per CVE keeps the free plan going
FIELDS = ["id", "title", "type", "href", "published", "modified", "cvelist"]
DEFAULT_KEY_FILE = Path.home() / ".config" / "pyre" / "vulners.key"

_KEY = re.compile(r"[A-Za-z0-9_-]{16,256}")
_GITHUB_REPO = re.compile(r"/([A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:/.*)?")

# Vulners collection -> how the UI names it. Anything else is shown by its own id.
COLLECTIONS = {
    "0daydb": "0daydb",
    "canvas": "Canvas",
    "exploitdb": "Exploit-DB",
    "exploitpack": "ExploitPack",
    "gitee": "Gitee",
    "githubexploit": "GitHub",
    "kittysploit": "KittySploit",
    "metasploit": "Metasploit",
    "packetstorm": "Packet Storm",
    "zdt": "0day.today",
}


@dataclass(frozen=True)
class Record:
    """One exploit record, already checked: every field is plain text and `url` is http(s)."""

    id: str
    title: str
    collection: str
    url: str
    published: str | None
    cves: list[str]
    github_repo: str | None = None  # owner/repo, when the record is a GitHub repository
    exploitdb_id: str | None = None

    @property
    def collection_name(self) -> str:
        return COLLECTIONS.get(self.collection, self.collection)


@dataclass(frozen=True)
class Found:
    records: list[Record]
    total: int  # how many Vulners has; more than `records` when one page was not enough


# ------------------------------------------------------------------ the key


def key_file() -> Path:
    return Path(os.environ.get("PYRE_VULNERS_KEY_FILE", str(DEFAULT_KEY_FILE))).expanduser()


def key_source() -> Literal["env", "file"] | None:
    """Where the key comes from, without giving the key; None = not connected."""
    if _env_key():
        return "env"
    return "file" if load_key() else None


def _env_key() -> str | None:
    env = os.environ.get("VULNERS_API_KEY", "").strip()
    return env if _KEY.fullmatch(env) else None


def load_key() -> str | None:
    try:
        key = _env_key() or key_file().read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return key if _KEY.fullmatch(key) else None


def save_key(raw: str) -> None:
    key = raw.strip()
    if not _KEY.fullmatch(key):
        raise InputError(
            "That does not look like a Vulners API key (letters, digits, - and _ only). "
            "Copy it from the API keys tab of your Vulners account."
        )
    path = key_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # private from the start
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    tmp.replace(path)


def forget_key() -> None:
    key_file().unlink(missing_ok=True)


# ------------------------------------------------------------------ search


def search(cve: str, fetcher: net.Fetcher, key: str) -> Found:
    body = {
        "query": f'bulletinFamily:exploit AND ("{cve}")',
        "size": PAGE_SIZE,
        "skip": 0,
        "fields": FIELDS,
    }
    try:
        text = fetcher.post_json(
            SEARCH_URL, body, source="vulners", headers={"X-Api-Key": key}, check=_check
        )
    except net.FetchError as exc:
        raise net.FetchError(_explain(exc), status=exc.status) from exc
    data = json.loads(text)["data"]
    hits = [h.get("_source") for h in data.get("search") or [] if isinstance(h, dict)]
    records = [r for r in (_record(h, cve) for h in hits if isinstance(h, dict)) if r is not None]
    total = data.get("total")
    return Found(records, total if isinstance(total, int) else len(records))


def _check(text: str) -> None:
    """Vulners reports errors inside a 200 answer too; those must not land in the cache."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise net.FetchError("vulners: expected JSON, got something else") from exc
    inner = data.get("data") if isinstance(data, dict) else None
    if not isinstance(inner, dict) or data.get("result") == "error" or "error" in inner:
        message = str(inner.get("error", "")) if isinstance(inner, dict) else ""
        raise net.FetchError(f"vulners: {_plain(message, 200) or 'unexpected answer'}")


def _explain(exc: net.FetchError) -> str:
    if exc.status in (401, 403):
        return (
            f"Vulners refused the key (HTTP {exc.status}). Check that it is still active and has "
            "the api scope, then connect it again."
        )
    if exc.status in (402, 429):
        return (
            f"Vulners says the key's limit is used up (HTTP {exc.status}). The other sources "
            "still work."
        )
    return str(exc)


def _plain(value: object, limit: int) -> str:
    text = value if isinstance(value, str) else ""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]


def _strings(value: object) -> Iterable[str]:
    return (v for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def _record(src: dict[str, Any], cve: str) -> Record | None:
    """The text search also finds records that only mention the CVE; those are left out."""
    rid = _plain(src.get("id"), 150)
    kind = _plain(src.get("type"), 40).lower()
    cves = list(dict.fromkeys(c.strip().upper() for c in _strings(src.get("cvelist"))))
    if not rid or not kind or cve not in cves:
        return None
    href = _plain(src.get("href"), 500)
    try:
        parts = urlsplit(href)
        host = (parts.hostname or "").removeprefix("www.")
    except ValueError:
        parts, host = urlsplit(""), ""
    if parts.scheme not in ("http", "https") or not host:
        href = f"https://vulners.com/{quote(kind, safe='')}/{quote(rid, safe=':')}"
    repo = edb = None
    if kind == "githubexploit" and host == "github.com":
        m = _GITHUB_REPO.fullmatch(parts.path)
        repo = m[1] if m else None
    elif kind == "exploitdb":
        m = re.fullmatch(r"EDB-ID:(\d+)", rid)
        edb = m[1] if m else None
    return Record(
        id=rid,
        title=_plain(src.get("title"), 300),
        collection=kind,
        url=href,
        published=_plain(src.get("published") or src.get("modified"), 40) or None,
        cves=[c for c in cves if re.fullmatch(r"CVE-\d{4}-\d{4,}", c)],
        github_repo=repo,
        exploitdb_id=edb,
    )
