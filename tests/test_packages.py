"""Working out a PoC's packages without running them. A small made-up PyPI; no network."""

from __future__ import annotations

import hashlib
import io
import tarfile
from typing import Any

import pytest

from pyre import net, packages
from pyre.errors import InputError


def _sdist(name: str, version: str, files: dict[str, str]) -> bytes:
    return packages.pack_source(name, version, files).data


class FakeIndex:
    def __init__(self) -> None:
        self.releases: dict[str, dict[str, dict[str, Any]]] = {}
        self.blobs: dict[str, bytes] = {}
        self.downloaded: list[str] = []

    def add(self, name: str, version: str, *, needs: list[str] | None = None, **kw: Any) -> None:
        sdist: bytes | None = kw.pop("sdist", None)
        tag = kw.pop("tag", "py3-none-any")
        filename = f"{name}-{version}.tar.gz" if sdist else f"{name}-{version}-{tag}.whl"
        data = sdist or f"wheel {filename}".encode()
        url = f"https://files.pythonhosted.org/{filename}"
        self.blobs[url] = data
        rel = self.releases.setdefault(name, {}).setdefault(version, {"files": [], "needs": needs})
        rel["files"].append(
            {
                "filename": filename,
                "packagetype": "sdist" if sdist else "bdist_wheel",
                "url": url,
                "size": len(data),
                "digests": {"sha256": hashlib.sha256(data).hexdigest()},
                **kw,
            }
        )

    def project(self, name: str) -> dict[str, Any] | None:
        rels = self.releases.get(name)
        if rels is None:
            return None
        last = list(rels)[-1]
        return {
            "info": {"version": last, "requires_dist": rels[last]["needs"]},
            "releases": {v: r["files"] for v, r in rels.items()},
        }

    def release(self, name: str, version: str) -> dict[str, Any]:
        return {
            "info": {"version": version, "requires_dist": self.releases[name][version]["needs"]}
        }

    def file(self, url: str, sha256: str, size: int) -> bytes:
        self.downloaded.append(url)
        return self.blobs[url]


@pytest.fixture
def index() -> FakeIndex:
    ix = FakeIndex()
    ix.add("base", "1.0")
    ix.add("base", "2.0")
    ix.add("base", "3.0rc1")
    ix.add("tool", "1.0", needs=["base<2", 'winonly ; sys_platform == "win32"'])
    ix.add("tool", "1.1", needs=["base<2", 'fast ; extra == "speed"'])
    ix.add("fast", "0.1")
    ix.add("setuptools", "80.0")
    ix.add("wheel", "0.45")
    return ix


def _names(pkgs: packages.PackageSet) -> list[str]:
    return pkgs.labels


def test_newest_fitting_release_with_what_it_needs(index: FakeIndex) -> None:
    assert _names(packages.collect(["tool"], index)) == ["base==1.0", "tool==1.1"]
    assert _names(packages.collect(["base"], index)) == ["base==2.0"]  # no pre-release
    assert _names(packages.collect(["tool==1.0"], index)) == ["base==1.0", "tool==1.0"]


def test_a_later_demand_changes_an_earlier_choice(index: FakeIndex) -> None:
    # base is asked for first without a limit; tool then needs base<2
    assert _names(packages.collect(["base", "tool"], index)) == ["base==1.0", "tool==1.1"]


def test_extras_are_followed_only_when_asked(index: FakeIndex) -> None:
    assert "fast==0.1" in _names(packages.collect(["tool[speed]"], index))


def test_what_cannot_be_had_is_reported_and_left_out(index: FakeIndex) -> None:
    index.add("linuxless", "1.0", tag="cp312-cp312-win_amd64")
    index.add("newer", "1.0", requires_python=">=3.14")
    index.add("pulled", "1.0", yanked=True)
    pkgs = packages.collect(["base", "gone-pkg", "linuxless", "newer", "pulled"], index)
    assert pkgs.requirements == ("base",)
    text = "\n".join(pkgs.problems)
    assert "gone-pkg: not on PyPI (never published, or removed)" in text
    for name in ("linuxless", "newer", "pulled"):
        assert f"{name}: no release" in text


def test_the_best_wheel_for_the_box_is_taken(index: FakeIndex) -> None:
    index.add("bin", "1.0", sdist=_sdist("bin", "1.0", {"setup.py": ""}))
    index.add("bin", "1.0", tag="cp312-cp312-macosx_11_0_arm64")
    index.add("bin", "1.0", tag="cp312-cp312-musllinux_1_2_x86_64")
    index.add("bin", "1.0", tag="cp312-cp312-manylinux_2_17_x86_64")
    index.add("bin", "1.0", tag="cp312-cp312-manylinux_2_40_x86_64")  # newer glibc than the box
    [f] = packages.collect(["bin"], index).files
    assert f.filename == "bin-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"


def test_source_packages_are_read_and_never_run(index: FakeIndex) -> None:
    trap = "raise SystemExit('this must never run on the lab machine')"
    info = "Metadata-Version: 2.1\nName: src\nRequires-Dist: base<2\n\nRequires-Dist: not-this\n"
    index.add("src", "1.0", sdist=_sdist("src", "1.0", {"setup.py": trap, "PKG-INFO": info}))
    # needed, and what pip builds it with
    assert _names(packages.collect(["src"], index)) == [
        "base==1.0",
        "setuptools==80.0",
        "src==1.0",
        "wheel==0.45",
    ]
    build = '[build-system]\nrequires = ["base>=2"]\n'
    index.add("own", "1.0", sdist=_sdist("own", "1.0", {"pyproject.toml": build}))
    # the build has its own environment, so another version of base may go with it
    assert _names(packages.collect(["own", "base<2"], index)) == [
        "base==1.0",
        "base==2.0",
        "own==1.0",
    ]


def test_an_old_source_package_lists_its_needs_in_the_egg_info() -> None:
    requires = 'six\n\n[:python_version < "3"]\nenum34\n\n[dev]\npytest\n'
    data = _sdist("old", "1.0", {"old.egg-info/requires.txt": requires, "PKG-INFO": "Name: old\n"})
    needs, build = packages.read_sdist("old-1.0.tar.gz", data)
    assert [str(n) for n in needs] == ["six", 'enum34; python_version < "3"']
    assert [b.name for b in build] == ["setuptools", "wheel"]


def test_a_broken_or_hostile_archive_is_harmless() -> None:
    assert packages.read_sdist("x-1.tar.gz", b"garbage")[0] == []
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        link = tarfile.TarInfo("x-1/PKG-INFO")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(link)
    assert packages.read_sdist("x-1.tar.gz", buf.getvalue())[0] == []


def test_limits(index: FakeIndex, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(InputError, match="more than 40 requirements"):
        packages.collect(["base"] * 41, index)
    monkeypatch.setattr(packages, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(InputError, match="limit"):
        packages.collect(["base"], index)
    monkeypatch.setattr(packages, "MAX_PACKAGES", 1)
    with pytest.raises(InputError, match="more than 1 packages"):
        packages.collect(["tool"], index)


# ------------------------------------------------------------------ requirements.txt


def test_read_requirements() -> None:
    text = (
        "# comment\nrequests==2.31  # pinned\n\n-r more.txt\n--index-url https://evil.example/simple\n"
        "git+https://github.com/a/b\ntool @ https://evil.example/tool.whl\naiohttp>=3 \\\n  ,<4\n"
    )
    files = {"requirements.txt": text.encode(), "more.txt": b"-r requirements.txt\ncolorama\n"}
    reqs, problems = packages.read_requirements(files)
    assert reqs == ["requests==2.31", "colorama", "aiohttp<4,>=3"]
    assert len(problems) == 3
    assert any("--index-url" in p for p in problems)
    assert any("tool: comes from an address" in p for p in problems)
    assert packages.read_requirements({"poc.py": b"x"}) == ([], [])


def test_the_users_choice_not_to_install() -> None:
    files = {"requirements.txt": b"requests\n"}
    fetcher = net.RecordedFetcher(root=None)  # type: ignore[arg-type]
    assert packages.for_poc(files, [], fetcher, read_file=False) is None
    assert packages.for_poc({}, [], fetcher) is None


def test_missing_module_hint() -> None:
    claim = "Traceback…\nModuleNotFoundError: No module named 'Crypto.Cipher'"
    assert packages.missing_module(claim) == ("Crypto", "pycryptodome")
    assert packages.missing_module("ModuleNotFoundError: No module named 'aiohttp'") == (
        "aiohttp",
        "aiohttp",
    )
    assert packages.missing_module("SUCCESS") is None and packages.missing_module(None) is None


# ------------------------------------------------------------------ download


class _Resp(io.BytesIO):
    pass


def test_files_come_only_from_pypi_and_must_match_their_checksum() -> None:
    pypi = packages.PyPI(net.RecordedFetcher(root=None), lambda *_a, **_k: _Resp(b"data"))  # type: ignore[arg-type]
    good = hashlib.sha256(b"data").hexdigest()
    url = "https://files.pythonhosted.org/x.whl"
    assert pypi.file(url, good, 4) == b"data"
    with pytest.raises(net.FetchError, match="checksum"):
        pypi.file(url, "0" * 64, 4)
    for bad in (
        "https://evil.example/x.whl",
        "http://files.pythonhosted.org/x.whl",
        "file:///etc/x",
    ):
        with pytest.raises(net.FetchError, match="outside"):
            pypi.file(bad, good, 4)


def test_a_source_package_made_to_waste_time_or_crash_the_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in (("x-1/big", b"0" * 5000), ("x-1/PKG-INFO", b"Requires-Dist: six\n")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    assert [r.name for r in packages.read_sdist("x-1.tar.gz", buf.getvalue())[0]] == ["six"]
    monkeypatch.setattr(packages, "MAX_UNPACKED_BYTES", 4000)
    assert packages.read_sdist("x-1.tar.gz", buf.getvalue())[0] == []

    deep = _sdist("x", "1", {"pyproject.toml": "a = " + "[" * 100_000})
    assert [r.name for r in packages.read_sdist("x-1.tar.gz", deep)[1]] == ["setuptools", "wheel"]
    for junk in (deep[: len(deep) // 2], b"PK\x03\x04junk", b"\xfd7zXZ\x00junk", b""):
        packages.read_sdist("x-1.tar.gz", junk)
        packages.read_sdist("x-1.zip", junk)


def test_source_packages_count_against_the_total_while_choosing(
    index: FakeIndex, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("one", "two"):
        index.add(name, "1.0", sdist=_sdist(name, "1.0", {"PKG-INFO": "Name: x\n"}))
    monkeypatch.setattr(packages, "MAX_TOTAL_BYTES", 150)
    with pytest.raises(InputError, match="limit"):
        packages.collect(["one", "two"], index)


def test_a_huge_archive_header_is_not_read_into_memory() -> None:
    import tracemalloc

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("x-1/a")
        info.pax_headers = {"comment": "0" * (100 * 1024 * 1024)}
        tf.addfile(info)
    data = buf.getvalue()
    buf.close()
    assert len(data) < 1024 * 1024
    tracemalloc.start()
    try:
        packages.read_sdist("x-1.tar.gz", data)
        assert tracemalloc.get_traced_memory()[1] < 10 * 1024 * 1024
    finally:
        tracemalloc.stop()


def test_the_requirement_that_applies_here_is_the_one_installed(index: FakeIndex) -> None:
    index.add("foo", "1.0")
    index.add("foo", "2.0")
    lines = ['foo>=2.0; python_version >= "3"', 'foo==1.0; python_version < "3"']
    got = packages.collect(lines, index)
    assert got.requirements == (lines[0],) and got.labels == ["foo==2.0"]


@pytest.mark.parametrize(
    "line", ["x; " + "(" * 5000 + 'python_version > "3"' + ")" * 5000, "x==" + "9" * 5000]
)
def test_a_requirement_made_to_break_the_parser_is_a_problem_not_a_crash(line: str) -> None:
    found, problems = packages.read_requirements({"requirements.txt": f"{line}\nsix\n".encode()})
    assert found == ["six"] and len(problems) == 1
