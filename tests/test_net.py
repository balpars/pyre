"""Fetch layer: cache, TTL, rate limit, recorded responses — no network."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import pytest

from pyre import net


class _CountingFetcher(net.HttpFetcher):
    calls: int = 0

    def _download(self, url: str, source: str, headers: dict[str, str]) -> str:
        self.calls += 1
        return f"body-{self.calls}"


def test_cache_hit_avoids_second_download(tmp_path: Path) -> None:
    f = _CountingFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    assert f.get_text("https://x/a", source="osv") == "body-1"
    assert f.get_text("https://x/a", source="osv") == "body-1"
    assert f.calls == 1


def test_refresh_bypasses_cache(tmp_path: Path) -> None:
    f = _CountingFetcher(cache_dir=tmp_path, refresh=True, sleep=lambda _s: None)
    f.get_text("https://x/a", source="osv")
    assert f.get_text("https://x/a", source="osv") == "body-2"


def test_expired_cache_is_refetched(tmp_path: Path) -> None:
    f = _CountingFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    f.get_text("https://x/a", source="osv")
    path = tmp_path / "http" / "osv" / f"{net.cache_key('https://x/a')}.json"
    data = json.loads(path.read_text())
    data["fetched_at"] = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    path.write_text(json.dumps(data))
    assert f.get_text("https://x/a", source="osv") == "body-2"


def test_corrupt_cache_is_ignored(tmp_path: Path) -> None:
    f = _CountingFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    path = tmp_path / "http" / "osv" / f"{net.cache_key('https://x/a')}.json"
    path.parent.mkdir(parents=True)
    path.write_text("{broken")
    assert f.get_text("https://x/a", source="osv") == "body-1"


def test_rate_limit_sleeps_between_calls_to_same_source(tmp_path: Path) -> None:
    slept: list[float] = []
    f = _CountingFetcher(cache_dir=tmp_path, refresh=True, sleep=slept.append)
    f.get_text("https://x/1", source="nvd")
    f.get_text("https://x/2", source="nvd")
    assert len(slept) == 1 and slept[0] > 5.0


def test_api_key_relaxes_rate_limit(tmp_path: Path) -> None:
    slept: list[float] = []
    f = _CountingFetcher(cache_dir=tmp_path, refresh=True, sleep=slept.append)
    f.get_text("https://x/1", source="nvd", headers={"apiKey": "k"})
    f.get_text("https://x/2", source="nvd", headers={"apiKey": "k"})
    assert all(s < 1.0 for s in slept)


def test_recorded_fetcher_roundtrip_and_404(tmp_path: Path) -> None:
    net.record(tmp_path, "osv", "https://x/ok", '{"id": "CVE-1"}')
    net.record(tmp_path, "osv", "https://x/missing", "", status=404)
    f = net.RecordedFetcher(tmp_path)
    assert net.get_json(f, "https://x/ok", source="osv") == {"id": "CVE-1"}
    with pytest.raises(net.FetchNotFound):
        f.get_text("https://x/missing", source="osv")
    with pytest.raises(net.FetchError, match="no recording"):
        f.get_text("https://x/unrecorded", source="osv")


def test_get_json_rejects_non_json(tmp_path: Path) -> None:
    net.record(tmp_path, "osv", "https://x/html", "<html>")
    with pytest.raises(net.FetchError, match="JSON"):
        net.get_json(net.RecordedFetcher(tmp_path), "https://x/html", source="osv")


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def test_download_retries_on_incomplete_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A truncated chunked response (GitHub trees over a flaky link) is retried, not fatal."""
    import http.client

    attempts: list[int] = []

    def flaky_urlopen(req: object, timeout: float | None = None) -> _FakeResponse:
        attempts.append(1)
        if len(attempts) == 1:
            raise http.client.IncompleteRead(b"half", 99)
        return _FakeResponse(b'{"ok": true}')

    monkeypatch.setattr(net.urllib.request, "urlopen", flaky_urlopen)
    f = net.HttpFetcher(cache_dir=tmp_path, refresh=True, sleep=lambda _s: None)
    assert f.get_text("https://x/tree", source="github_api") == '{"ok": true}'
    assert len(attempts) == 2


def _age(cache: Path, url: str, source: str, **delta: float) -> None:
    path = cache / "http" / source / f"{net.cache_key(url)}.json"
    data = json.loads(path.read_text())
    data["fetched_at"] = (datetime.now(UTC) - timedelta(**delta)).isoformat()
    path.write_text(json.dumps(data))


def test_with_the_network_off_an_old_copy_is_used_quickly_and_said_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url, sleeps, tries = "https://x/a", [], []
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=sleeps.append)

    def no_network(req: object, timeout: float | None = None) -> _FakeResponse:
        tries.append(timeout)
        raise OSError("no route to host")

    monkeypatch.setattr(net.urllib.request, "urlopen", lambda *_a, **_k: _FakeResponse(b"old"))
    assert f.get_text(url, source="osv") == "old" and f.saved_from is None
    monkeypatch.setattr(net.urllib.request, "urlopen", no_network)
    _age(tmp_path, url, "osv", days=9)
    assert f.get_text(url, source="osv") == "old"
    assert f.saved_from is not None and datetime.now(UTC) - f.saved_from > timedelta(days=8)
    assert f.get_text(url, source="osv") == "old"
    assert tries == [6.0] and sleeps == []  # one short try, then the source is left alone

    with pytest.raises(net.FetchError):  # nothing saved: an error, and just as quickly
        f.get_text("https://x/b", source="vulhub_raw")
    assert len(tries) == 2 and sleeps == []
    net._silent_until.clear()
    with pytest.raises(net.FetchError):  # the first sign of trouble: the usual retries
        f.get_text("https://x/b", source="vulhub_raw")
    assert len(tries) == 2 + 4


def test_an_answer_of_the_source_is_never_replaced_by_an_old_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import email.message
    import urllib.error

    url = "https://x/a"
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    monkeypatch.setattr(net.urllib.request, "urlopen", lambda *_a, **_k: _FakeResponse(b"old"))
    f.get_text(url, source="osv")
    _age(tmp_path, url, "osv", days=9)

    def gone(*_a: object, **_k: object) -> _FakeResponse:
        raise urllib.error.HTTPError(url, 404, "gone", email.message.Message(), None)

    monkeypatch.setattr(net.urllib.request, "urlopen", gone)
    with pytest.raises(net.FetchNotFound):
        f.get_text(url, source="osv")


def test_an_error_inside_an_answer_does_not_mean_the_network_is_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    monkeypatch.setattr(f, "_post", lambda *_a: '{"result": "error"}')

    def check(_text: str) -> None:
        raise net.FetchError("vulners: refused")

    with pytest.raises(net.FetchError, match="refused"):
        f.post_json("https://x/a", {}, source="vulners", check=check)
    assert net._silent_until == {}
