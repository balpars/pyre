"""PoC search (metadata only), selection and quarantine — no network; archives are synthetic."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from pyre import net, poc_search
from pyre.lab import quarantine

REC = Path(__file__).parent / "recordings" / "http"


@pytest.fixture
def result() -> poc_search.SearchResult:
    return poc_search.search("cve-2021-41773", net.RecordedFetcher(REC))


def test_search_merges_sources_and_paginates(result: poc_search.SearchResult) -> None:
    assert result.sources == {"github": "ok", "exploitdb": "ok"}
    gh = [c for c in result.candidates if c.source == "github"]
    edb = [c for c in result.candidates if c.source == "exploitdb"]
    assert len(gh) > 100  # two pages
    assert {c.id for c in edb} == {"edb:50383", "edb:50512"}
    assert next(c for c in edb if c.id == "edb:50512").related_cves == ["CVE-2021-42013"]
    assert len({c.id for c in result.candidates}) == len(result.candidates)
    # Exploit-DB first, then by stars, descending
    stars = [c.stars or 0 for c in gh]
    assert stars == sorted(stars, reverse=True)


def test_search_only_requests_metadata_urls(tmp_path: Path) -> None:
    f = net.RecordedFetcher(REC)
    poc_search.search("CVE-2021-41773", f)
    assert all(
        u.startswith(("https://api.github.com/search/", poc_search.EXPLOITDB_INDEX))
        for u in f.requested
    )


def test_auto_select_filters(result: poc_search.SearchResult) -> None:
    ids = poc_search.auto_select(result, max_count=5, min_stars=50, languages=["python"])
    assert 0 < len(ids) <= 5
    picked = [c for c in result.candidates if c.id in ids]
    assert all((c.language or "").lower() == "python" for c in picked)
    assert all(c.source == "exploitdb" or (c.stars or 0) >= 50 for c in picked)


def test_selection_roundtrip(tmp_path: Path) -> None:
    sel = poc_search.Selection(cve_id="CVE-2021-41773", mode="manual", ids=["edb:50383"])
    poc_search.save_selection(sel, tmp_path)
    assert poc_search.load_selection("cve-2021-41773", tmp_path).ids == ["edb:50383"]  # type: ignore[union-attr]
    assert poc_search.load_selection("CVE-2099-0001", tmp_path) is None


# ------------------------------------------------------------ quarantine


def _tar(entries: list[tarfile.TarInfo | tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for e in entries:
            if isinstance(e, tarfile.TarInfo):
                tf.addfile(e)
            else:
                name, data = e
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _link(name: str, target: str, kind: bytes = tarfile.SYMTYPE) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = target
    return ti


def test_safe_extract_strips_root_and_makes_readonly(tmp_path: Path) -> None:
    arc = _tar(
        [
            ("owner-repo-abc/main.py", b"#!/usr/bin/env python3\nprint(1)\n"),
            ("owner-repo-abc/requirements.txt", b"requests==2.31\n"),
            ("owner-repo-abc/README.md", b"Usage:\n  python3 main.py -u http://x\n"),
        ]
    )
    dest = tmp_path / "q"
    assert quarantine.safe_extract(arc, dest) == []
    assert (dest / "main.py").exists()
    assert oct((dest / "main.py").stat().st_mode)[-3:] == "444"
    inv = quarantine.inventory(dest)
    assert inv.languages == {"python": 1}
    assert inv.dependency_files == ["requirements.txt"]
    assert inv.usage_lines == ["python3 main.py -u http://x"]
    assert next(f for f in inv.files if f.path == "main.py").shebang == "/usr/bin/env python3"
    assert len(inv.content_hash) == 64


@pytest.mark.parametrize(
    "bad",
    [
        _link("evil", "/etc/passwd"),
        _link("evil2", "../../x", tarfile.LNKTYPE),
        ("../escape.txt", b"x"),
        ("/abs/path.txt", b"x"),
    ],
)
def test_dangerous_members_rejected(
    bad: tarfile.TarInfo | tuple[str, bytes], tmp_path: Path
) -> None:
    arc = _tar([("ok.txt", b"fine"), bad])
    dest = tmp_path / "q"
    rejected = quarantine.safe_extract(arc, dest)
    assert len(rejected) == 1
    assert [p.name for p in dest.rglob("*") if p.is_file()] == ["ok.txt"]
    assert not (tmp_path / "escape.txt").exists()


def test_archive_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quarantine, "MAX_FILES", 3)
    arc = _tar([(f"f{i}.txt", b"x") for i in range(5)])
    with pytest.raises(quarantine.QuarantineError, match="limits"):
        quarantine.safe_extract(arc, tmp_path / "q")


def test_garbage_archive_rejected(tmp_path: Path) -> None:
    with pytest.raises(quarantine.QuarantineError):
        quarantine.safe_extract(b"this is not an archive", tmp_path / "q")


def test_fetch_is_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYRE_ALLOW_POC_FETCH", raising=False)
    with pytest.raises(quarantine.QuarantineError, match="disabled"):
        quarantine.require_fetch_allowed()


def test_a_list_from_an_old_saved_copy_says_so() -> None:
    from datetime import UTC, datetime

    fetcher = net.RecordedFetcher(REC)
    fetcher.saved_from = datetime(2026, 1, 2, tzinfo=UTC)  # type: ignore[attr-defined]
    [note] = poc_search.search("CVE-2021-41773", fetcher).notes
    assert "did not answer" in note and "2026-01-02" in note
