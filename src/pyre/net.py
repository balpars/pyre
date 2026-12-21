"""Single entry point for external service calls: cache, rate limit, timeout.

The Context Gatherer (OSV, NVD, Vulhub) and PoC search (GitHub, Exploit-DB) go
through this layer. Tests run without network via `RecordedFetcher`.

Cache and test recordings use the SAME format: `{"url", "fetched_at", "body"}`
in `<root>/<source>/<sha16(url)>.json`. To turn a real response into a test
recording, copying the cache file under `tests/recordings/http/` is enough
(trimming `body` if needed).

Only the URL goes out (CVE ID, public repo name), and for Vulners a JSON body with
the CVE ID. The User-Agent is generic; it carries no user information. Headers can
hold a key, so they are never written to the cache or put in an error.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from .errors import PyreError

USER_AGENT = "pyre-research-tool/0.1"
DEFAULT_TTL = timedelta(days=1)
_QUICK_TIMEOUT_S = 6.0  # when an older copy can stand in
_SILENT_S = 60.0  # how long a source that did not answer is not asked again
_ANY = "*"  # the key for "nothing could be reached": one short try per request, no retries
_silent_until: dict[str, float] = {}  # shared by all fetchers: each page makes its own

# Minimum time (s) between two requests to the same source. Looser with an API key.
_MIN_INTERVAL: dict[str, float] = {
    "nvd": 6.5,  # without key: 5 requests / 30 s
    "nvd+key": 0.7,  # with key: 50 requests / 30 s
    "github": 6.5,  # search without key: 10 / min
    "github+key": 2.1,  # search with key: 30 / min
    "vulners+key": 1.0,
}


class FetchError(PyreError):
    """External service did not respond or returned an unexpected response."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # the HTTP status, when there was an answer


class FetchNotFound(FetchError):
    """Source returned 404 (e.g. a CVE that is not in OSV)."""


class NoConnection(FetchError):
    """The source could not be reached at all (as opposed to an answer that is an error)."""


class Fetcher(Protocol):
    def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str: ...

    def post_json(
        self,
        url: str,
        body: dict[str, Any],
        *,
        source: str,
        headers: dict[str, str] | None = None,
        check: Callable[[str], None] | None = None,
    ) -> str:
        """POST a JSON body. `check` raises FetchError for an answer that must not be cached."""
        ...


def get_json(
    fetcher: Fetcher, url: str, *, source: str, headers: dict[str, str] | None = None
) -> Any:
    text = fetcher.get_text(url, source=source, headers=headers)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise FetchError(f"{source}: expected JSON, got something else ({url})") from exc


def cache_key(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def post_key(url: str, body: dict[str, Any]) -> str:
    """What stands for the URL in the cache and in recordings when the request has a body."""
    return f"{url} {json.dumps(body, sort_keys=True, separators=(',', ':'))}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib repeats every header to the new address, a key included; so a POST never follows."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def default_cache_dir() -> Path:
    base = os.environ.get("PYRE_CACHE_DIR")
    return Path(base) if base else Path.home() / ".cache" / "pyre"


@dataclass
class HttpFetcher:
    """Real network. Cache lives under `cache_dir/http/<source>/`."""

    cache_dir: Path = field(default_factory=default_cache_dir)
    refresh: bool = False
    ttl: timedelta = DEFAULT_TTL
    timeout: float = 30.0
    sleep: Any = time.sleep
    # Set when a source did not answer and an older saved copy was used: the oldest one's date.
    saved_from: datetime | None = None
    _last: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _call: threading.local = field(default_factory=threading.local)

    def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
        return self._cached(
            url, source, headers, lambda: self._download(url, source, headers or {})
        )

    def post_json(
        self,
        url: str,
        body: dict[str, Any],
        *,
        source: str,
        headers: dict[str, str] | None = None,
        check: Callable[[str], None] | None = None,
    ) -> str:
        def send() -> str:
            text = self._post(url, json.dumps(body).encode(), source, headers or {})
            if check is not None:
                check(text)
            return text

        # No older copy for these: the answer depends on the user's key, and an error must show.
        return self._cached(post_key(url, body), source, headers, send, old_ok=False)

    def _cached(
        self,
        key: str,
        source: str,
        headers: dict[str, str] | None,
        load: Callable[[], str],
        *,
        old_ok: bool = True,
    ) -> str:
        path = self.cache_dir / "http" / source / f"{cache_key(key)}.json"
        old = None
        if not self.refresh:
            old = _read_cache(path)
            if old is not None and datetime.now(UTC) - old[0] <= self.ttl:
                return old[1]
            old = old if old_ok else None
        # With an older copy at hand, a source that does not answer costs one short try, and is
        # then left alone for a while: PYRE has to stay usable with the network off (a demo).
        if old is not None and _silent_until.get(source, 0.0) > time.monotonic():
            return self._use_old(old)
        self._throttle(source, headers)
        no_network = _silent_until.get(_ANY, 0.0) > time.monotonic()
        self._call.quick = old is not None or no_network
        try:
            body = load()
        except FetchError as exc:
            if isinstance(exc, NoConnection):  # likely the same for every source
                _silent_until[_ANY] = time.monotonic() + _SILENT_S
            elif exc.status is None or exc.status < 500:
                raise
            if old is None:
                raise
            _silent_until[source] = time.monotonic() + _SILENT_S
            return self._use_old(old)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {"url": key, "fetched_at": datetime.now(UTC).isoformat(), "body": body},
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        tmp.replace(path)
        return body

    def _use_old(self, old: tuple[datetime, str]) -> str:
        with self._lock:
            self.saved_from = min(self.saved_from or old[0], old[0])
        return old[1]

    def _throttle(self, source: str, headers: dict[str, str] | None) -> None:
        keyed = any(k.lower() in {"apikey", "authorization", "x-api-key"} for k in (headers or {}))
        interval = _MIN_INTERVAL.get(f"{source}+key" if keyed else source, 0.0)
        with self._lock:
            wait = self._last.get(source, 0.0) + interval - time.monotonic()
            if wait > 0:
                self.sleep(wait)
            self._last[source] = time.monotonic()

    retries: int = 3

    def _download(self, url: str, source: str, headers: dict[str, str]) -> str:
        """Retries with exponential backoff on 429, 5xx (NVD often returns 503), and
        transient read failures such as a truncated chunked response (`IncompleteRead`,
        seen on GitHub's large trees endpoint over a flaky link)."""
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
        return self._send(req, urllib.request.urlopen, source)

    def _post(self, url: str, data: bytes, source: str, headers: dict[str, str]) -> str:
        """Like `_download`, but a 429 is final: on a small plan it means the limit is used up."""
        req = urllib.request.Request(
            url,
            data=data,
            headers={"User-Agent": USER_AGENT, "Content-Type": "application/json", **headers},
        )
        return self._send(
            req, urllib.request.build_opener(_NoRedirect).open, source, retry_429=False
        )

    def _send(
        self,
        req: urllib.request.Request,
        send: Callable[..., Any],
        source: str,
        *,
        retry_429: bool = True,
    ) -> str:
        url = req.full_url
        quick = getattr(self._call, "quick", False)
        retries = 0 if quick else self.retries
        timeout = min(self.timeout, _QUICK_TIMEOUT_S) if quick else self.timeout
        for attempt in range(retries + 1):
            try:
                with send(req, timeout=timeout) as resp:
                    raw: bytes = resp.read()
                return raw.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise FetchNotFound(f"{source}: not found ({url})", status=404) from exc
                transient = exc.code >= 500 or (exc.code == 429 and retry_429)
                if transient and attempt < retries:
                    self.sleep(2.0 * 2**attempt)
                    continue
                raise FetchError(f"{source}: HTTP {exc.code} ({url})", status=exc.code) from exc
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                OSError,
            ) as exc:
                if attempt < retries:
                    self.sleep(2.0 * 2**attempt)
                    continue
                raise NoConnection(f"{source}: connection error: {exc} ({url})") from exc
        raise AssertionError("unreachable")  # pragma: no cover


def saved_note(fetcher: Fetcher, what: str) -> str | None:
    """A sentence for the user when a source did not answer and an older saved copy was used."""
    when = getattr(fetcher, "saved_from", None)
    if when is None:
        return None
    return f"{what} did not answer, so this uses PYRE's own copy from {when:%Y-%m-%d %H:%M} UTC."


def _read_cache(path: Path) -> tuple[datetime, str] | None:
    """(when it was fetched, the body), however old."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        fetched = datetime.fromisoformat(data["fetched_at"])
    except (OSError, ValueError, KeyError):
        return None
    body = data.get("body")
    return (fetched, body) if isinstance(body, str) else None


@dataclass
class RecordedFetcher:
    """For tests: returns only recorded responses, never goes to the network.

    Raises `FetchNotFound` if the recording has `"status": 404`.
    """

    root: Path
    requested: list[str] = field(default_factory=list)

    def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
        self.requested.append(url)
        return self._recorded(url, source)

    def post_json(
        self,
        url: str,
        body: dict[str, Any],
        *,
        source: str,
        headers: dict[str, str] | None = None,
        check: Callable[[str], None] | None = None,
    ) -> str:
        self.requested.append(url)
        text = self._recorded(post_key(url, body), source)
        if check is not None:
            check(text)
        return text

    def _recorded(self, url: str, source: str) -> str:
        path = self.root / source / f"{cache_key(url)}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise FetchError(f"no recording: {source} {url} -> {path}") from exc
        if data.get("status") == 404:
            raise FetchNotFound(f"{source}: not found ({url})")
        body = data["body"]
        assert isinstance(body, str)
        return body


def record(root: Path, source: str, url: str, body: str, *, status: int = 200) -> Path:
    """Write a test recording (used by the recording helper scripts and tests)."""
    path = root / source / f"{cache_key(url)}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {"url": url, "fetched_at": "recorded", "body": body}
    if status != 200:
        payload["status"] = status
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def make_fetcher(*, refresh: bool = False) -> Fetcher:
    """If `PYRE_HTTP_RECORDINGS` is set, only recorded responses (tests, offline demo)."""
    rec = os.environ.get("PYRE_HTTP_RECORDINGS")
    if rec:
        return RecordedFetcher(Path(rec))
    return HttpFetcher(refresh=refresh)
