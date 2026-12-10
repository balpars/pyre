"""The only point of contact with the operating system. Tests pass in a fake `Shell`."""

from __future__ import annotations

import os
import platform
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class Background(Protocol):
    def stop(self) -> None: ...


class Shell(Protocol):
    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult: ...

    def spawn(self, argv: Sequence[str]) -> Background: ...

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        """Reads from byte `offset` onward as UTF-8 (replace); None if the file does not exist."""
        ...

    def file_size(self, path: Path) -> int | None: ...

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        """(inode, size); None if the file does not exist. Tells a rotated log apart."""
        ...

    def list_dir(self, path: Path) -> list[Path]:
        """Entries of a directory (empty if it does not exist)."""
        ...

    def is_root(self) -> bool: ...

    def machine(self) -> str: ...


class _Proc:
    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()


class LocalShell:
    """The real machine (as root on the lab VM)."""

    def run(self, argv: Sequence[str], *, timeout: float = 60.0) -> CommandResult:
        try:
            done = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return CommandResult(127, "", f"command not found: {argv[0]}")
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"timed out ({timeout:.0f} s): {' '.join(argv)}")
        return CommandResult(done.returncode, done.stdout, done.stderr)

    def spawn(self, argv: Sequence[str]) -> Background:
        proc = subprocess.Popen(list(argv), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return _Proc(proc)

    def read_text(self, path: Path, offset: int = 0) -> str | None:
        try:
            with path.open("rb") as fh:
                fh.seek(offset)
                return fh.read().decode("utf-8", errors="replace")
        except FileNotFoundError:
            return None

    def file_size(self, path: Path) -> int | None:
        try:
            return path.stat().st_size
        except FileNotFoundError:
            return None

    def file_ident(self, path: Path) -> tuple[int, int] | None:
        try:
            st = path.stat()
        except FileNotFoundError:
            return None
        return st.st_ino, st.st_size

    def list_dir(self, path: Path) -> list[Path]:
        try:
            return sorted(path.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            return []

    def is_root(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return geteuid is not None and geteuid() == 0

    def machine(self) -> str:
        return platform.machine()
