"""PoC quarantine (lab VM only): archive download, safe extraction, inventory.

PoC content never lands on the Mac and nothing is executed:
  - git is NOT used: an archive pinned to a commit is downloaded (no hooks, submodules, LFS)
  - extraction: absolute paths, `..`, symlinks/hardlinks, device files are rejected;
    size and file count are limited (zip bomb); everything is read-only
  - inventory: file list, hashes, languages, shebangs, dependency files
    — only this goes back to the Mac

Off by default: `fetch_archive` refuses to run without explicit permission
(PYRE_ALLOW_POC_FETCH=1); it is tested only with synthetic test archives.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import tarfile
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, Field

from ..errors import PyreError

QUARANTINE_ROOT = Path("/var/lib/pyre/quarantine")
MAX_TOTAL = 50 * 1024 * 1024
MAX_FILE = 10 * 1024 * 1024
MAX_FILES = 5000

_DEP_FILES = {
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "setup.py": "python",
    "Pipfile": "python",
    "pom.xml": "java",
    "build.gradle": "java",
    "go.mod": "go",
    "package.json": "javascript",
    "Gemfile": "ruby",
    "Cargo.toml": "rust",
}
_LANG_EXT = {
    ".py": "python",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".js": "javascript",
    ".sh": "shell",
    ".pl": "perl",
    ".c": "c",
    ".rs": "rust",
    ".php": "php",
}
_USAGE = re.compile(
    r"(?i)^\s*(?:\$\s*)?(?:python3?|java\s+-jar|go\s+run|ruby|node|bash|sh|\./)\S*\s.*$"
)


class QuarantineError(PyreError):
    """The archive is not safe, or quarantine is disabled."""


class FileEntry(BaseModel):
    path: str
    size: int
    sha256: str
    shebang: str | None = None


class Inventory(BaseModel):
    content_hash: str  # hash of the (path, hash) list of all files
    files: list[FileEntry] = Field(default_factory=list)
    languages: dict[str, int] = Field(default_factory=dict)  # language -> file count
    dependency_files: list[str] = Field(default_factory=list)
    usage_lines: list[str] = Field(default_factory=list)  # from the README; UNTRUSTED text
    rejected: list[str] = Field(default_factory=list)  # entries not extracted, with the reason
    total_bytes: int = 0


def safe_extract(archive: bytes, dest: Path) -> list[str]:
    """Safely extract a tar(.gz) archive. Returns: rejected entries (with the reason).

    The single top-level directory in GitHub archives (owner-repo-sha/) is dropped.
    """
    if dest.exists() and any(dest.iterdir()):
        raise QuarantineError(f"destination directory is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True)
    rejected: list[str] = []
    total = 0
    count = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(archive), mode="r:*")  # noqa: SIM115 — closed by `with tf:` right below
    except tarfile.TarError as exc:
        raise QuarantineError(f"could not read archive: {exc}") from exc
    with tf:
        members = tf.getmembers()
        prefix = _common_root(members)
        for m in members:
            name = m.name[len(prefix) :] if prefix and m.name.startswith(prefix) else m.name
            if not name or name in (".", "./"):
                continue
            pure = PurePosixPath(name)
            if pure.is_absolute() or ".." in pure.parts:
                rejected.append(f"{m.name}: path escapes the destination")
                continue
            if m.issym() or m.islnk():
                rejected.append(f"{m.name}: link ({m.linkname})")
                continue
            if m.isdir():
                continue
            if not m.isreg():
                rejected.append(f"{m.name}: special file")
                continue
            if m.size > MAX_FILE:
                rejected.append(f"{m.name}: too large ({m.size} bytes)")
                continue
            count += 1
            total += m.size
            if count > MAX_FILES or total > MAX_TOTAL:
                raise QuarantineError("archive limits exceeded (file count or total size)")
            target = dest / pure
            if not target.resolve().is_relative_to(dest.resolve()):
                rejected.append(f"{m.name}: path escapes the destination")
                continue
            src = tf.extractfile(m)
            if src is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            data = src.read(MAX_FILE + 1)
            target.write_bytes(data)
            os.chmod(target, 0o444)
    for d in sorted((p for p in dest.rglob("*") if p.is_dir()), key=lambda p: -len(p.parts)):
        os.chmod(d, 0o555)
    os.chmod(dest, 0o555)
    return rejected


def _common_root(members: list[tarfile.TarInfo]) -> str:
    tops = {m.name.split("/", 1)[0] for m in members if m.name}
    if len(tops) == 1:
        top = tops.pop()
        if any("/" in m.name for m in members):
            return top + "/"
    return ""


def inventory(root: Path, rejected: list[str] | None = None) -> Inventory:
    files: list[FileEntry] = []
    langs: dict[str, int] = {}
    deps: list[str] = []
    usage: list[str] = []
    total = 0
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        rel = p.relative_to(root).as_posix()
        data = p.read_bytes()
        total += len(data)
        shebang = None
        if data.startswith(b"#!"):
            shebang = data.split(b"\n", 1)[0][2:].decode("utf-8", errors="replace").strip()[:120]
        files.append(
            FileEntry(
                path=rel, size=len(data), sha256=hashlib.sha256(data).hexdigest(), shebang=shebang
            )
        )
        lang = _LANG_EXT.get(p.suffix.lower())
        if lang:
            langs[lang] = langs.get(lang, 0) + 1
        if p.name in _DEP_FILES:
            deps.append(rel)
        if p.name.lower().startswith("readme") and len(usage) < 20:
            for line in data.decode("utf-8", errors="replace").splitlines():
                if _USAGE.match(line) and len(line) < 300:
                    usage.append(line.strip())
                    if len(usage) >= 20:
                        break
    digest = hashlib.sha256("\n".join(f"{f.path}\t{f.sha256}" for f in files).encode()).hexdigest()
    return Inventory(
        content_hash=digest,
        files=files,
        languages=langs,
        dependency_files=deps,
        usage_lines=usage,
        rejected=rejected or [],
        total_bytes=total,
    )


def fetch_allowed() -> bool:
    return os.environ.get("PYRE_ALLOW_POC_FETCH") == "1"


def require_fetch_allowed() -> None:
    if not fetch_allowed():
        raise QuarantineError(
            "PoC download is disabled by default. "
            "To enable it, set PYRE_ALLOW_POC_FETCH=1 in the lab VM."
        )
