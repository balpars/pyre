"""The user's own PoC: files the user hands PYRE, run once in the lab's researcher box.

This is not PoC download (that stays locked, `lab/quarantine.py`): PYRE does not fetch the PoC. (The
Python packages it asks for do come from PyPI, to the lab: `packages.py`.) The user
uploads the files in the web UI (or points the lab CLI at a directory) and gives the command line.
The files travel to the lab on stdin, run only inside the researcher box as alice (the sandbox
built for hostile PoCs, with honeytokens and the sinkhole), and the run is judged like any other.
There is no expected corner: the verdict is the answer.

Unpacking follows the quarantine rules: no absolute paths, no `..`, no links or special files,
limited size and file count. Nothing here runs the PoC.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import shlex
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, Field, field_validator, model_validator

from .errors import InputError
from .packages import MAX_REQUIREMENTS, parse_requirement
from .testbed import PLACEHOLDERS

REF_PREFIX = "upload:"
MAX_FILES = 200
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_COMMAND = 1000
MAX_LISTENERS = 5
# Left out of an archive without a word: VCS metadata and macOS resource forks.
_SKIP_PARTS = {".git", "__MACOSX", ".DS_Store"}
# One path segment: letters, digits, spaces and common punctuation; no quotes or control chars.
_NAME = re.compile(r"^[\w.+@=,()\[\] -]+$")
_INTERPRETERS = {
    "python": "python",
    "python3": "python",
    "node": "javascript",
    "bash": "shell",
    "sh": "shell",
    "ruby": "ruby",
    "perl": "perl",
    "java": "java",
    "go": "go",
    "php": "php",
}
_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".sh": "shell",
    ".rb": "ruby",
    ".pl": "perl",
    ".jar": "java",
    ".java": "java",
    ".go": "go",
    ".php": "php",
}


def clean_path(name: str) -> str:
    """A file's path inside the PoC, as given; InputError if it could leave /work."""
    pure = PurePosixPath(name.replace("\\", "/"))
    parts = [p for p in pure.parts if p not in ("", ".")]
    if not parts or pure.is_absolute() or ".." in parts:
        raise InputError(f"{name[:80]!r}: a PoC file path must stay inside the PoC")
    ok = all(_NAME.match(p) and p == p.strip() for p in parts)
    if len(parts) > 20 or len(name) > 200 or not ok:
        raise InputError(f"{name[:80]!r}: unsupported file name")
    return "/".join(parts)


def _skipped(name: str) -> bool:
    return any(p in _SKIP_PARTS for p in PurePosixPath(name.replace("\\", "/")).parts)


def _strip_root(files: dict[str, bytes]) -> dict[str, bytes]:
    """Drop the single top-level directory a GitHub archive has (`repo-main/…`)."""
    tops = {k.split("/", 1)[0] for k in files}
    if len(tops) == 1 and all("/" in k for k in files):
        return {k.split("/", 1)[1]: v for k, v in files.items()}
    return files


class _Budget:
    def __init__(self) -> None:
        self.count = 0
        self.total = 0

    def add(self, name: str, size: int) -> None:
        if size > MAX_FILE_BYTES:
            raise InputError(f"{name[:80]}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        self.count += 1
        self.total += size
        if self.count > MAX_FILES:
            raise InputError(f"more than {MAX_FILES} files")
        if self.total > MAX_TOTAL_BYTES:
            raise InputError(f"more than {MAX_TOTAL_BYTES // (1024 * 1024)} MB in all")


def _unzip(data: bytes, budget: _Budget) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise InputError(f"could not read the zip archive: {exc}") from exc
    with zf:
        for info in zf.infolist():
            if info.is_dir() or _skipped(info.filename):
                continue
            mode = info.external_attr >> 16
            if mode and (mode & 0o170000) not in (0, 0o100000):  # links, devices…
                raise InputError(f"{info.filename[:80]}: not a regular file")
            name = clean_path(info.filename)
            budget.add(name, info.file_size)
            with zf.open(info) as fh:  # read no more than the stated size (zip bomb)
                body = fh.read(info.file_size + 1)
            if len(body) != info.file_size:
                raise InputError(f"{name}: size does not match the archive")
            out[name] = body
    return out


def _untar(data: bytes, budget: _Budget) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")  # noqa: SIM115 — closed by `with`
    except tarfile.TarError as exc:
        raise InputError(f"could not read the tar archive: {exc}") from exc
    with tf:
        for m in tf.getmembers():
            if m.isdir() or _skipped(m.name):
                continue
            if not m.isreg():
                raise InputError(f"{m.name[:80]}: not a regular file")
            name = clean_path(m.name)
            budget.add(name, m.size)
            fh = tf.extractfile(m)
            out[name] = fh.read(m.size) if fh is not None else b""
    return out


def unpack(uploads: list[tuple[str, bytes]]) -> dict[str, bytes]:
    """The PoC's files from what the user uploaded: one archive (.zip, .tar, .tar.gz, .tgz),
    unpacked, or the files themselves under their own names."""
    budget = _Budget()
    if len(uploads) == 1:
        name, data = uploads[0]
        lower = name.lower()
        if lower.endswith(".zip"):
            return _strip_root(_unzip(data, budget))
        if lower.endswith((".tar", ".tar.gz", ".tgz")):
            return _strip_root(_untar(data, budget))
    out: dict[str, bytes] = {}
    for name, data in uploads:
        base = clean_path(Path(name.replace("\\", "/")).name)
        if base in out:
            raise InputError(f"{base}: uploaded twice")
        budget.add(base, len(data))
        out[base] = data
    return out


def read_dir(root: Path) -> dict[str, bytes]:
    """The PoC's files from a directory (lab CLI). Links are refused, not followed."""
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    budget = _Budget()
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if _skipped(rel) or (p.is_dir() and not p.is_symlink()):
            continue
        if p.is_symlink() or not p.is_file():
            raise InputError(f"{rel}: not a regular file")
        name = clean_path(rel)
        budget.add(name, p.stat().st_size)
        out[name] = p.read_bytes()
    return out


class UserPoc(BaseModel):
    """What the web sends to the lab: the files (base64), the command line and its limits."""

    name: str = Field(default="uploaded PoC", max_length=80)
    files: dict[str, str]  # path → base64 of the bytes
    command: str = Field(max_length=MAX_COMMAND)
    timeout_s: int = Field(default=60, ge=5, le=600)
    listeners: list[int] = Field(default_factory=list, max_length=MAX_LISTENERS)
    # Python packages from PyPI, installed in the researcher box with the sensors on: the PoC's
    # requirements.txt (when `install`) and the ones the user names.
    install: bool = True
    packages: list[str] = Field(default_factory=list, max_length=MAX_REQUIREMENTS)

    @field_validator("name")
    @classmethod
    def _plain_name(cls, v: str) -> str:
        v = " ".join(v.split())
        return v or "uploaded PoC"

    @field_validator("packages")
    @classmethod
    def _requirements(cls, v: list[str]) -> list[str]:
        try:
            return list(dict.fromkeys(str(parse_requirement(p)) for p in v if p.strip()))
        except InputError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("listeners")
    @classmethod
    def _ports(cls, v: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in v):
            raise ValueError("a callback port is between 1 and 65535")
        return list(dict.fromkeys(v))

    @model_validator(mode="after")
    def _check(self) -> UserPoc:
        if not self.files:
            raise ValueError("no PoC files")
        budget = _Budget()
        for name, b64 in self.files.items():
            if clean_path(name) != name:
                raise ValueError(f"{name[:80]!r}: not a normalized path")
            try:
                size = len(base64.b64decode(b64, validate=True))
            except (binascii.Error, ValueError) as exc:
                raise ValueError(f"{name[:80]}: not base64") from exc
            budget.add(name, size)
        self.argv()  # the command must parse
        return self

    @classmethod
    def build(
        cls,
        files: dict[str, bytes],
        command: str,
        *,
        name: str = "uploaded PoC",
        timeout_s: int = 60,
        listeners: list[int] | None = None,
        install: bool = True,
        packages: list[str] | None = None,
    ) -> UserPoc:
        return cls(
            name=name,
            files={k: base64.b64encode(v).decode("ascii") for k, v in files.items()},
            command=command,
            timeout_s=timeout_s,
            listeners=listeners or [],
            install=install,
            packages=packages or [],
        )

    def blobs(self) -> dict[str, bytes]:
        return {k: base64.b64decode(v) for k, v in self.files.items()}

    def argv(self) -> list[str]:
        """The command line, split like a shell would (nothing is run through a shell)."""
        if any(c in self.command for c in "\x00\r\n"):
            raise InputError("the command is one line")
        try:
            argv = shlex.split(self.command)
        except ValueError as exc:
            raise InputError(f"the command does not parse: {exc}") from exc
        if not argv:
            raise InputError("the command is empty")
        return argv

    def content_hash(self) -> str:
        lines = sorted(f"{k}\t{hashlib.sha256(v).hexdigest()}" for k, v in self.blobs().items())
        return hashlib.sha256("\n".join(lines).encode()).hexdigest()

    @property
    def ref(self) -> str:
        return f"{REF_PREFIX}{self.content_hash()[:12]}"

    def language(self) -> str | None:
        argv = self.argv()
        lang = _INTERPRETERS.get(Path(argv[0]).name)
        if lang:
            return lang
        for a in argv:
            if lang := _EXTENSIONS.get(Path(a).suffix.lower()):
                return lang
        return None

    def uses_target(self) -> bool:
        """Whether the command gets the target from PYRE (a PoC may also hard-code it)."""
        return any(p in self.command for p in PLACEHOLDERS[:3])
