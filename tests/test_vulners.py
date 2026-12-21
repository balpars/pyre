"""Vulners as an optional PoC source. The answers here follow the documented shape of the API and
are made up; no test talks to vulners.com."""

from __future__ import annotations

import json
import stat
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from pyre import net, poc_search, vulners
from pyre.errors import InputError

REC = Path(__file__).parent / "recordings" / "http"
CVE = "CVE-2021-41773"
KEY = "TESTKEY0123456789ABCDEF"


def _hit(rid: str, kind: str, href: str, **more: Any) -> dict[str, Any]:
    src = {"id": rid, "type": kind, "href": href, "title": f"{kind} record", "cvelist": [CVE]}
    return {"_source": {**src, "published": "2021-10-06T00:00:00", **more}}


HITS = [
    _hit("EDB-ID:50383", "exploitdb", "https://www.exploit-db.com/exploits/50383"),
    _hit("AAAA-1", "githubexploit", "https://github.com/Blackcoffee-Test/Only-In-Vulners"),
    _hit(
        "MSF:AUXILIARY-SCANNER-HTTP-APACHE_NORMALIZE_PATH-",
        "metasploit",
        "https://github.com/rapid7/metasploit-framework/blob/master/modules/x.rb",
        cvelist=[CVE, "CVE-2021-42013"],
    ),
    _hit("PACKETSTORM:164418", "packetstorm", "javascript:alert(1)", title="Apache\n<b>2.4.49</b>"),
    _hit("OTHER:1", "zdt", "https://example.org/1", cvelist=["CVE-2020-0001"]),  # only mentions it
]


class FakeFetcher(net.RecordedFetcher):
    """Recorded GitHub and Exploit-DB, and a canned Vulners answer."""

    def __init__(self, answer: dict[str, Any] | str) -> None:
        super().__init__(REC)
        self.answer = answer if isinstance(answer, str) else json.dumps(answer)
        self.posts: list[tuple[str, dict[str, Any], dict[str, str] | None]] = []

    def post_json(self, url: str, body: dict[str, Any], **kw: Any) -> str:
        self.posts.append((url, body, kw["headers"]))
        kw["check"](self.answer)
        return self.answer


def _ok(hits: list[dict[str, Any]], total: int | None = None) -> dict[str, Any]:
    return {"result": "OK", "data": {"search": hits, "total": total or len(hits)}}


def test_without_a_key_vulners_is_never_asked() -> None:
    f = FakeFetcher(_ok(HITS))
    res = poc_search.search(CVE, f)
    assert f.posts == [] and set(res.sources) == {"github", "exploitdb"}


def test_only_the_cve_id_and_metadata_fields_are_sent() -> None:
    f = FakeFetcher(_ok(HITS))
    poc_search.search(CVE, f, vulners_key=KEY)
    [(url, body, headers)] = f.posts  # one request
    assert url == "https://vulners.com/api/v3/search/lucene/"
    assert headers == {"X-Api-Key": KEY} and KEY not in url + json.dumps(body)
    assert body["query"] == f'bulletinFamily:exploit AND ("{CVE}")'
    assert "sourceData" not in body["fields"] and "description" not in body["fields"]


def test_known_pocs_are_marked_and_new_ones_added() -> None:
    known = next(
        c
        for c in poc_search.search(CVE, net.RecordedFetcher(REC)).candidates
        if c.source == "github"
    )
    twin = _hit("BBBB-2", "githubexploit", f"https://github.com/{known.name.upper()}")
    res = poc_search.search(CVE, FakeFetcher(_ok([*HITS, twin])), vulners_key=KEY)
    by_id = {c.id: c for c in res.candidates}
    assert res.sources["vulners"] == "ok" and res.counts["vulners"] == 5
    assert by_id["edb:50383"].source == "exploitdb" and by_id["edb:50383"].also_in == ["vulners"]
    assert by_id[known.id].also_in == ["vulners"] and by_id[known.id].stars == known.stars
    assert len({i.lower() for i in by_id}) == len(res.candidates)  # no PoC twice

    new = by_id["gh:Blackcoffee-Test/Only-In-Vulners"]
    assert (new.source, new.collection, new.stars) == ("vulners", "GitHub", None)
    msf = by_id["vulners:MSF:AUXILIARY-SCANNER-HTTP-APACHE_NORMALIZE_PATH-"]
    assert msf.collection == "Metasploit" and msf.related_cves == ["CVE-2021-42013"]
    assert "vulners:OTHER:1" not in by_id  # the record is about another CVE
    assert "vulners" not in {c.source for c in res.candidates[: len(res.candidates) - 3]}


def test_a_hostile_link_is_replaced_and_text_is_flattened() -> None:
    res = poc_search.search(CVE, FakeFetcher(_ok(HITS)), vulners_key=KEY)
    ps = next(c for c in res.candidates if c.id == "vulners:PACKETSTORM:164418")
    assert ps.url == "https://vulners.com/packetstorm/PACKETSTORM:164418"
    assert ps.description == "Apache <b>2.4.49</b>"  # one line; the page escapes it


def test_auto_pick_leaves_vulners_records_to_the_user() -> None:
    res = poc_search.search(CVE, FakeFetcher(_ok(HITS)), vulners_key=KEY)
    ids = poc_search.auto_select(res, max_count=1000)
    assert not [i for i in ids if i.startswith("vulners:") or "Only-In-Vulners" in i]


def test_a_long_list_says_so() -> None:
    res = poc_search.search(CVE, FakeFetcher(_ok(HITS, total=240)), vulners_key=KEY)
    assert res.notes == [
        "Vulners has 240 records for this CVE. PYRE reads the first 100 (one request)."
    ]


@pytest.mark.parametrize(
    "answer",
    [
        "<html>Just a moment...</html>",
        {"result": "error", "data": {"error": "Wrong api key", "errorCode": 111}},
        {"result": "OK"},
        [],
    ],
)
def test_a_bad_answer_does_not_hide_the_other_sources(answer: Any) -> None:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    res = poc_search.search(CVE, FakeFetcher(text), vulners_key=KEY)
    assert res.sources["vulners"].startswith("error: ") and res.sources["github"] == "ok"
    assert len(res.candidates) > 100


# ------------------------------------------------------------------ the key


def test_the_key_file_is_private(tmp_path: Path) -> None:
    assert vulners.load_key() is None and vulners.key_source() is None
    vulners.save_key(f"  {KEY}\n")
    path = vulners.key_file()
    assert path.parent == tmp_path and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert vulners.load_key() == KEY and vulners.key_source() == "file"
    vulners.forget_key()
    assert vulners.load_key() is None and not path.exists()


def test_the_environment_comes_first(monkeypatch: pytest.MonkeyPatch) -> None:
    vulners.save_key(KEY)
    monkeypatch.setenv("VULNERS_API_KEY", "FROMTHEENVIRONMENT01")
    assert vulners.load_key() == "FROMTHEENVIRONMENT01" and vulners.key_source() == "env"


@pytest.mark.parametrize(
    "bad", ["", "short", "has spaces in the middle", "x" * 300, "a\r\nHost: b" * 4]
)
def test_a_malformed_key_is_refused_without_repeating_it(bad: str) -> None:
    with pytest.raises(InputError) as err:
        vulners.save_key(bad)
    assert not bad or bad not in str(err.value)
    assert vulners.load_key() is None


# ------------------------------------------------------------------ over HTTP


class _Handler(BaseHTTPRequestHandler):
    status = 200
    seen: list[tuple[str, str | None]]

    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).seen.append((f"{self.command} {self.path}", self.headers.get("X-Api-Key")))
        body = json.dumps(_ok(HITS)).encode()
        self.send_response(self.status)
        if self.status == 302:
            self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *_args: Any) -> None:
        pass


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[_Handler]]:
    handler = type("Handler", (_Handler,), {"seen": []})
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setattr(vulners, "SEARCH_URL", f"http://127.0.0.1:{httpd.server_port}/search")
    yield handler
    httpd.shutdown()
    httpd.server_close()


def test_answers_are_cached_without_the_key(server: type[_Handler], tmp_path: Path) -> None:
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    assert vulners.search(CVE, f, KEY) == vulners.search(CVE, f, KEY)
    assert server.seen == [("POST /search", KEY)]  # the second one came from the cache
    [cached] = (tmp_path / "http" / "vulners").iterdir()
    assert KEY not in cached.read_text() and CVE in json.loads(cached.read_text())["url"]


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "refused the key"), (403, "refused the key"), (429, "limit is used up")],
)
def test_refusals_say_what_to_do_and_are_not_retried(
    server: type[_Handler], tmp_path: Path, status: int, message: str
) -> None:
    server.status = status
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    with pytest.raises(net.FetchError, match=message) as err:
        vulners.search(CVE, f, KEY)
    assert KEY not in str(err.value) and len(server.seen) == 1
    assert not (tmp_path / "http" / "vulners").exists()  # an error is asked again next time


def test_the_key_never_follows_a_redirect(server: type[_Handler], tmp_path: Path) -> None:
    server.status = 302
    f = net.HttpFetcher(cache_dir=tmp_path, sleep=lambda _s: None)
    with pytest.raises(net.FetchError):
        vulners.search(CVE, f, KEY)
    assert server.seen == [("POST /search", KEY)]


def test_a_broken_key_in_the_environment_is_not_called_connected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("VULNERS_API_KEY", "not a key!")
    monkeypatch.setattr(vulners, "key_file", lambda: tmp_path / "key")
    assert vulners.key_source() is None and vulners.load_key() is None
    vulners.save_key(KEY)
    assert vulners.key_source() == "file" and vulners.load_key() == KEY
