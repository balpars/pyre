"""The Python packages a PoC needs: worked out and downloaded without running any of them.

A real PoC comes with a `requirements.txt`, and a trojan can hide in one of those packages instead
of in the PoC itself. So the packages are INSTALLED inside the researcher box, with the sensors on, as
part of the detonation (`lab/docker_runner.py`). The box has no internet, so somebody has to
fetch the files first. That is this module, on the lab machine:

  read_requirements   the PoC's requirements.txt, as PyPI requirements
  resolve             which release of which package, with everything they need in turn
  Fetched             the files, checked against PyPI's sha256

`pip download` is not used on purpose: for a source package it runs the package's own setup.py to
learn its dependencies, which would run hostile code on the lab machine with nothing watching.
Here metadata is only read: PyPI's JSON, and the text files inside a source package.

Only pypi.org and files.pythonhosted.org are contacted. A requirement that points anywhere else
(a git address, a URL) is left out and reported.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import re
import tarfile
import tomllib
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

from packaging.markers import InvalidMarker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import Tag, compatible_tags, cpython_tags
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import Version

from . import net
from .errors import InputError

MAX_REQUIREMENTS = 40  # what one PoC may ask for
MAX_PACKAGES = 120  # with everything those need
MAX_FILE_BYTES = 80 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_UNPACKED_BYTES = 1024 * 1024 * 1024  # of a source package, while its metadata is read
MAX_READ_BYTES = 64 * 1024 * 1024  # of that, what is kept in memory: headers and metadata files
MAX_REQUIREMENT_CHARS = 1000
_ROUNDS = 8
_AT_ONCE = 8  # requests to PyPI in parallel
_FILE_HOST = "files.pythonhosted.org"

# The researcher box: Ubuntu 24.04, CPython 3.12, x86_64, glibc 2.39.
PYTHON = "3.12.3"
_PY = (3, 12)
_GLIBC_MINOR = 39
_PLATFORMS = [
    *(f"manylinux_2_{m}_x86_64" for m in range(_GLIBC_MINOR, 4, -1)),
    "manylinux2014_x86_64",
    "manylinux2010_x86_64",
    "manylinux1_x86_64",
    "linux_x86_64",
]
_TAG_RANK: dict[Tag, int] = {
    t: i
    for i, t in enumerate(
        [
            *cpython_tags(_PY, platforms=_PLATFORMS),
            *compatible_tags(_PY, interpreter="cp312", platforms=_PLATFORMS),
        ]
    )
}
_ENVIRONMENT = {
    "implementation_name": "cpython",
    "implementation_version": PYTHON,
    "os_name": "posix",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "platform_release": "6.8.0",
    "platform_system": "Linux",
    "platform_version": "",
    "python_full_version": PYTHON,
    "python_version": "3.12",
    "sys_platform": "linux",
}
# What pip installs to build a source package that does not say how it is built.
_DEFAULT_BUILD = ("setuptools>=40.8.0", "wheel")

# Import name -> package, where they differ and PoCs commonly use them (a hint for the user only).
IMPORT_TO_PACKAGE = {
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodomex",
    "OpenSSL": "pyOpenSSL",
    "bs4": "beautifulsoup4",
    "cv2": "opencv-python",
    "dns": "dnspython",
    "impacket": "impacket",
    "jwt": "PyJWT",
    "ldap3": "ldap3",
    "pwn": "pwntools",
    "scapy": "scapy",
    "serial": "pyserial",
    "socks": "PySocks",
    "yaml": "PyYAML",
}


@dataclass(frozen=True)
class PackageFile:
    name: str  # canonical
    version: str
    filename: str
    data: bytes = field(repr=False)

    @property
    def label(self) -> str:
        return f"{self.name}=={self.version}"


@dataclass(frozen=True)
class PackageSet:
    """What goes into the researcher box: package files and what `pip install` is asked for."""

    requirements: tuple[str, ...]
    files: tuple[PackageFile, ...]
    problems: tuple[str, ...] = ()  # shown to the user; the install goes on without them

    @property
    def labels(self) -> list[str]:
        return sorted({f.label for f in self.files})


class Index(Protocol):
    """PyPI, or a stand-in for the tests."""

    def project(self, name: str) -> dict[str, Any] | None: ...

    def release(self, name: str, version: str) -> dict[str, Any]: ...

    def file(self, url: str, sha256: str, size: int) -> bytes: ...


# ------------------------------------------------------------------ requirements


def parse_requirement(line: str) -> Requirement:
    """One requirement by name; InputError for anything that is not a PyPI package."""
    try:
        req = _requirement(line)
    except InvalidRequirement as exc:
        raise InputError(f"not a package requirement: {line[:80]!r}") from exc
    if req.url:
        raise InputError(f"{req.name}: comes from an address, not from PyPI, so it is left out")
    return req


def _requirement(line: str) -> Requirement:
    """`Requirement`, for text that may be made to break it (thousands of brackets or digits)."""
    if len(line) > MAX_REQUIREMENT_CHARS:
        raise InvalidRequirement("too long")
    try:
        return Requirement(line)
    except (RecursionError, ValueError) as exc:
        raise InvalidRequirement(str(exc)) from exc


def read_requirements(files: dict[str, bytes]) -> tuple[list[str], list[str]]:
    """(requirements, problems) from the PoC's top-level requirements.txt and what it includes."""
    out: list[str] = []
    problems: list[str] = []
    seen: set[str] = set()

    def read(path: str) -> None:
        if path in seen or path not in files:
            return
        seen.add(path)
        text = files[path].decode("utf-8-sig", errors="replace").replace("\\\n", " ")
        for raw in text.splitlines():
            line = re.sub(r"(^|\s)#.*", "", raw).strip()
            if not line:
                continue
            include = re.fullmatch(r"(?:-r|--requirement)[ =]?\s*(\S+)", line)
            if include:
                read(include[1].removeprefix("./"))
            elif line.startswith("-"):
                problems.append(f"requirements.txt: option left out: {line[:60]}")
            else:
                try:
                    out.append(str(parse_requirement(re.sub(r"\s--hash[= ]\S+", "", line).strip())))
                except InputError as exc:
                    problems.append(str(exc))

    read("requirements.txt")
    return list(dict.fromkeys(out)), problems


def missing_module(claim: str | None) -> tuple[str, str] | None:
    """(module, package to add) when the PoC's own output ends in a missing import. A hint for the
    user, from what the PoC printed; it never enters the verdict."""
    m = re.findall(r"ModuleNotFoundError: No module named '([\w.]{1,80})'", claim or "")
    if not m:
        return None
    top = m[-1].split(".")[0]
    return top, IMPORT_TO_PACKAGE.get(top, top)


# ------------------------------------------------------------------ PyPI


class PyPI:
    """pypi.org's JSON (through the shared cache) and the package files, checked by sha256."""

    def __init__(self, fetcher: net.Fetcher, opener: Callable[..., Any] | None = None) -> None:
        self.fetcher = fetcher
        self._open = opener or urllib.request.urlopen

    def project(self, name: str) -> dict[str, Any] | None:
        try:
            return self._json(f"https://pypi.org/pypi/{quote(name, safe='')}/json")
        except net.FetchNotFound:
            return None

    def release(self, name: str, version: str) -> dict[str, Any]:
        return self._json(
            f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
        )

    def _json(self, url: str) -> dict[str, Any]:
        data = net.get_json(self.fetcher, url, source="pypi")
        if not isinstance(data, dict):
            raise net.FetchError(f"pypi: unexpected answer ({url})")
        return data

    def file(self, url: str, sha256: str, size: int) -> bytes:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname != _FILE_HOST:
            raise net.FetchError(f"pypi: a package file outside {_FILE_HOST}: {url[:120]}")
        req = urllib.request.Request(url, headers={"User-Agent": net.USER_AGENT})
        try:
            with self._open(req, timeout=60) as resp:
                data: bytes = resp.read(size + 1)
        except (urllib.error.URLError, OSError) as exc:
            raise net.FetchError(
                f"pypi: could not download {parts.path.rsplit('/', 1)[-1]}: {exc}"
            ) from exc
        if hashlib.sha256(data).hexdigest() != sha256:
            raise net.FetchError(f"pypi: checksum mismatch: {parts.path.rsplit('/', 1)[-1]}")
        return data


# ------------------------------------------------------------------ choosing releases


@dataclass
class _Pick:
    version: Version
    file: dict[str, Any]
    needs: list[Requirement]
    data: bytes | None = None  # a source package is read for its metadata, so it is kept


class _Resolver:
    def __init__(self, index: Index) -> None:
        self.index = index
        self.problems: dict[str, None] = {}
        self._projects: dict[str, dict[str, Any] | None] = {}
        self._picks: dict[tuple[str, str], _Pick] = {}
        self.builds: list[Requirement] = []
        self._source_bytes = 0

    def resolve(self, roots: list[Requirement]) -> dict[str, _Pick]:
        """The newest release of each package that satisfies everyone who asks for it. Like pip,
        but without going back on a choice: a real conflict is left for pip to report."""
        demands: dict[str, list[Requirement]] = {}
        picks: dict[str, _Pick] = {}
        for _ in range(_ROUNDS):
            picks, now = self._walk(roots, demands)
            if all(p.version in _spec(now[name]) or not now[name] for name, p in picks.items()):
                break
            demands = now
        return picks

    def _walk(
        self, roots: list[Requirement], known: dict[str, list[Requirement]]
    ) -> tuple[dict[str, _Pick], dict[str, list[Requirement]]]:
        picks: dict[str, _Pick] = {}
        demands: dict[str, list[Requirement]] = {}
        done: set[tuple[str, frozenset[str]]] = set()
        queue = [(r, "") for r in roots]
        while queue:
            self._look_up(canonicalize_name(r.name) for r, extra in queue if _applies(r, extra))
            req, extra = queue.pop(0)
            if not _applies(req, extra):
                continue
            name = canonicalize_name(req.name)
            demands.setdefault(name, []).append(req)
            if name not in picks:
                if len(picks) >= MAX_PACKAGES:
                    raise InputError(f"the PoC needs more than {MAX_PACKAGES} packages")
                pick = self._pick(name, [*known.get(name, []), *demands[name]])
                if pick is None:
                    continue
                picks[name] = pick
            key = (name, frozenset(req.extras))
            if key in done:
                continue
            done.add(key)
            for e in ("", *sorted(req.extras)):
                queue += [(n, e) for n in picks[name].needs if e or _applies(n, "")]
        return picks, demands

    def _look_up(self, names: Iterable[str]) -> None:
        """Ask PyPI about everything that is waiting, at once; one by one takes minutes."""
        new = [n for n in dict.fromkeys(names) if n not in self._projects][:MAX_PACKAGES]
        if new:
            with ThreadPoolExecutor(_AT_ONCE) as pool:
                self._projects.update(zip(new, pool.map(self.index.project, new), strict=True))

    def _pick(self, name: str, wanted: list[Requirement]) -> _Pick | None:
        self._look_up([name])
        project = self._projects[name]
        if project is None:
            self.problems[f"{name}: not on PyPI (never published, or removed)"] = None
            return None
        spec = _spec(wanted)
        usable: list[tuple[Version, dict[str, Any]]] = []
        for text, files in (project.get("releases") or {}).items():
            try:
                version = Version(text)
            except ValueError:
                continue
            best = _best_file(files or [])
            if best is not None:
                usable.append((version, best))
        fits = list(spec.filter([v for v, _ in usable]))
        if not fits:
            what = f" that fits {spec}" if str(spec) else ""
            self.problems[f"{name}: no release{what} for Python 3.12 on Linux x86_64"] = None
            return None
        chosen = max(fits)
        file = next(f for v, f in usable if v == chosen)
        cached = self._picks.get((name, str(chosen)))
        if cached is None:
            cached = self._describe(name, chosen, file, project.get("info") or {})
            self._picks[(name, str(chosen))] = cached
        return cached

    def _describe(
        self, name: str, version: Version, file: dict[str, Any], latest: dict[str, Any]
    ) -> _Pick:
        if file["packagetype"] == "bdist_wheel":
            info = latest  # the project page already describes its newest release
            if str(latest.get("version")) != str(version):
                info = self.index.release(name, str(version)).get("info") or {}
            return _Pick(version, file, _requirements(info.get("requires_dist") or []))
        self._source_bytes += int(file["size"])  # downloaded now, before the total is known
        if self._source_bytes > MAX_TOTAL_BYTES:
            raise InputError(f"the PoC's packages are over the {_mb(MAX_TOTAL_BYTES)} MB limit")
        data = self.index.file(file["url"], file["digests"]["sha256"], int(file["size"]))
        needs, build = read_sdist(file["filename"], data)
        self.builds += build
        return _Pick(version, file, needs, data)


def _mb(size: int) -> int:
    return size // (1024 * 1024)


def _spec(wanted: list[Requirement]) -> SpecifierSet:
    spec = SpecifierSet()
    for r in wanted:
        spec &= r.specifier
    return spec


def _applies(req: Requirement, extra: str) -> bool:
    if req.marker is None:
        return extra == ""
    env = {**_ENVIRONMENT, "extra": extra}
    try:
        if extra and req.marker.evaluate({**_ENVIRONMENT, "extra": ""}):
            return False  # needed with or without the extra: already followed
        return req.marker.evaluate(env)
    except (InvalidMarker, KeyError, ValueError, RecursionError):
        return False


def _requirements(lines: list[Any]) -> list[Requirement]:
    out = []
    for line in lines:
        try:
            out.append(_requirement(str(line)))
        except InvalidRequirement:
            continue
    return out


def _best_file(files: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The wheel that fits the researcher box best, else the source package."""
    ranked: list[tuple[int, dict[str, Any]]] = []
    for f in files:
        if f.get("yanked") or int(f.get("size") or 0) > MAX_FILE_BYTES:
            continue
        try:
            if f.get("requires_python") and Version(PYTHON) not in SpecifierSet(
                f["requires_python"]
            ):
                continue
        except InvalidSpecifier:
            continue
        name = str(f.get("filename", ""))
        if f.get("packagetype") == "bdist_wheel":
            try:
                tags = parse_wheel_filename(name)[3]
            except InvalidWheelFilename:
                continue
            ranks = [_TAG_RANK[t] for t in tags if t in _TAG_RANK]
            if ranks:
                ranked.append((min(ranks), f))
        elif f.get("packagetype") == "sdist":
            try:
                parse_sdist_filename(name)
            except InvalidSdistFilename:
                continue
            ranked.append((len(_TAG_RANK), f))
    return min(ranked, key=lambda r: r[0])[1] if ranked else None


# ------------------------------------------------------------------ source packages, read as text


def read_sdist(filename: str, data: bytes) -> tuple[list[Requirement], list[Requirement]]:
    """(needs at run time, needs to be built), from the text files inside. Nothing is run or
    written to disk. What only setup.py knows cannot be read; the install in the box shows it."""
    texts = _sdist_texts(filename, data)
    needs = _requirements(
        re.findall(
            r"^Requires-Dist: (.+)$", texts.get("PKG-INFO", "").split("\n\n")[0], re.MULTILINE
        )
    )
    if not needs:
        needs = _egg_requires(texts.get("requires.txt", ""))
    build: list[str] = list(_DEFAULT_BUILD)
    try:
        system = tomllib.loads(texts.get("pyproject.toml", "")).get("build-system") or {}
        if isinstance(system.get("requires"), list):
            build = [str(r) for r in system["requires"]]
    except (tomllib.TOMLDecodeError, AttributeError, RecursionError):
        pass
    return needs, [r for r in _requirements(build) if not r.url]


# What the standard library raises on a broken (or deliberately broken) archive.
_BAD_ARCHIVE = (
    tarfile.TarError,
    zipfile.BadZipFile,
    OSError,
    EOFError,
    RuntimeError,  # an encrypted zip
    NotImplementedError,
    ValueError,
    zlib.error,
    lzma.LZMAError,
)


class _Capped(io.BufferedIOBase):
    """An unpacked archive that hands out only so many bytes. tarfile keeps a whole header in memory
    before it says how long it is, and 600 KB can unpack to a header of 600 MB."""

    def __init__(self, inner: gzip.GzipFile) -> None:
        self._inner = inner
        self._left = MAX_READ_BYTES

    def read(self, size: int | None = -1, /) -> bytes:
        if size is None or size < 0 or size > self._left:
            raise tarfile.ReadError("more to read than a package's metadata needs")
        self._left -= size
        return self._inner.read(size)

    def seek(self, offset: int, whence: int = 0, /) -> int:
        if whence != 0 or offset > MAX_UNPACKED_BYTES + tarfile.RECORDSIZE:
            raise tarfile.ReadError("unpacks to more than a package may")
        return self._inner.seek(offset)

    def tell(self) -> int:
        return self._inner.tell()


def _sdist_texts(filename: str, data: bytes) -> dict[str, str]:
    """PKG-INFO and pyproject.toml from the top directory, requires.txt from the .egg-info."""

    def wanted(path: str) -> str | None:
        parts = path.split("/")
        if len(parts) == 2 and parts[1] in ("PKG-INFO", "pyproject.toml"):
            return parts[1]
        if parts[-1] == "requires.txt" and len(parts) > 2 and parts[-2].endswith(".egg-info"):
            return "requires.txt"
        return None

    out: dict[str, str] = {}
    limit = 1024 * 1024
    try:
        if filename.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if (key := wanted(info.filename)) and info.file_size <= limit:
                        out.setdefault(key, zf.read(info).decode(errors="replace"))
        else:
            with (
                gzip.GzipFile(fileobj=io.BytesIO(data)) as gz,
                tarfile.open(fileobj=_Capped(gz), mode="r:") as tf,
            ):
                for m in tf:
                    if m.offset_data + m.size > MAX_UNPACKED_BYTES:
                        break  # a small file that unpacks to something huge: read no further
                    if m.isreg() and m.size <= limit and (key := wanted(m.name)):
                        fh = tf.extractfile(m)
                        if fh is not None:
                            out.setdefault(key, fh.read().decode(errors="replace"))
    except _BAD_ARCHIVE:
        pass  # pip in the box says what is wrong with it
    return {k: v.replace("\r\n", "\n") for k, v in out.items()}


def _egg_requires(text: str) -> list[Requirement]:
    """setuptools' requires.txt: `[extra:marker]` sections; only the unconditional part and plain
    marker sections matter here."""
    lines: list[str] = []
    marker = ""
    for raw in text.splitlines():
        line = raw.strip()
        section = re.fullmatch(r"\[([^:\]]*)(?::(.*))?\]", line)
        if section:
            marker = "skip" if section[1] else (section[2] or "")
        elif line and marker != "skip":
            lines.append(f"{line} ; {marker}" if marker else line)
    return _requirements(lines)


# ------------------------------------------------------------------ all of it


def collect(
    requirements: list[str], index: Index, *, problems: list[str] | None = None
) -> PackageSet:
    """Everything needed to install `requirements` with no network, downloaded and checked."""
    if len(requirements) > MAX_REQUIREMENTS:
        raise InputError(f"more than {MAX_REQUIREMENTS} requirements")
    resolver = _Resolver(index)
    picks = dict(resolver.resolve([parse_requirement(r) for r in requirements]))
    chosen: dict[str, tuple[str, _Pick]] = {p.file["filename"]: (n, p) for n, p in picks.items()}
    # Building a source package happens in an environment of its own, so its versions may differ.
    built = 0
    while built < len(resolver.builds):
        batch, built = resolver.builds[built:], len(resolver.builds)
        for r in dict.fromkeys(batch):
            for n, p in resolver.resolve([r]).items():
                chosen.setdefault(p.file["filename"], (n, p))
    if len(chosen) > MAX_PACKAGES:
        raise InputError(f"the PoC needs more than {MAX_PACKAGES} packages")
    total = sum(int(p.file["size"]) for _, p in chosen.values())
    if total > MAX_TOTAL_BYTES:
        raise InputError(
            f"the PoC's packages are {_mb(total)} MB, over the {_mb(MAX_TOTAL_BYTES)} MB limit"
        )

    def fetch(item: tuple[str, tuple[str, _Pick]]) -> PackageFile:
        filename, (name, p) = item
        f = p.file
        data = p.data
        if data is None:
            data = index.file(f["url"], f["digests"]["sha256"], int(f["size"]))
        return PackageFile(name=name, version=str(p.version), filename=filename, data=data)

    with ThreadPoolExecutor(_AT_ONCE) as pool:
        files = list(pool.map(fetch, chosen.items()))
    asked = [(r, parse_requirement(r)) for r in requirements]
    return PackageSet(
        requirements=tuple(
            r for r, q in asked if canonicalize_name(q.name) in picks and _applies(q, "")
        ),
        files=tuple(files),
        problems=(*(problems or []), *resolver.problems),
    )


def for_poc(
    files: dict[str, bytes], extra: list[str], fetcher: net.Fetcher, *, read_file: bool = True
) -> PackageSet | None:
    """The packages of an uploaded PoC: its requirements.txt plus what the user added."""
    found, problems = read_requirements(files) if read_file else ([], [])
    wanted = list(dict.fromkeys([*found, *extra]))
    if not wanted:
        return PackageSet((), (), tuple(problems)) if problems else None
    found_set = collect(wanted, PyPI(fetcher), problems=problems)
    old = net.saved_note(fetcher, "PyPI")
    return replace(found_set, problems=(*found_set.problems, old)) if old else found_set


def pack_source(name: str, version: str, files: dict[str, str]) -> PackageFile:
    """A source package from text files, byte-stable: PYRE's own testbed packages."""
    root = f"{name}-{version}"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        for rel, text in sorted(files.items()):
            info = tarfile.TarInfo(f"{root}/{rel}")
            body = text.encode()
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    return PackageFile(canonicalize_name(name), version, f"{root}.tar.gz", buf.getvalue())
