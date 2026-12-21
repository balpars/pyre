"""Run record and the on-disk run store.

Layout: runs/<run_id>/{run.json, observation.json, verdict.json, events.jsonl,
judgments.jsonl, raw/}
Later the web UI reads this store directly; the Pydantic models are the API schema.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ValidationError

from . import timeline
from .artifacts import Observation, PackageInstall, PoC, Target
from .errors import RunStoreError
from .events import JsonlSink
from .models import VerdictReport
from .timeline import Judgment, JudgmentSource

JUDGMENTS = "judgments.jsonl"

_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class RunRecord(BaseModel):
    """Summary of a run. The PoC claim lives here — not in the Observation."""

    run_id: str
    created_at: datetime
    mode: Literal["mock", "live"]
    cve_id: str
    poc: PoC
    target: Target
    poc_claim: str | None = None
    exit_code: int | None = None
    packages: PackageInstall | None = None  # installed for the PoC, in the same run
    verdict_report: VerdictReport


def new_run_id(cve_id: str, *, now: datetime | None = None) -> str:
    """`YYYYmmddTHHMMSSZ-<cve>-<6 hex>` — runs in the same second don't collide."""
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{cve_id.lower()}-{secrets.token_hex(3)}"


class RunStore:
    """Run files under `root/<run_id>/`. All text is UTF-8."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @classmethod
    def default(cls) -> RunStore:
        return cls(Path(os.environ.get("PYRE_RUNS_DIR", "runs")))

    def new_run_id(self, cve_id: str) -> str:
        return new_run_id(cve_id)

    def run_dir(self, run_id: str) -> Path:
        if not _RUN_ID.match(run_id) or ".." in run_id:
            raise RunStoreError(f"invalid run_id: {run_id!r}")
        return self.root / run_id

    def events_sink(self, run_id: str) -> JsonlSink:
        return JsonlSink(self.run_dir(run_id) / "events.jsonl")

    def save(self, record: RunRecord, observation: Observation) -> Path:
        d = self.run_dir(record.run_id)
        (d / "raw").mkdir(parents=True, exist_ok=True)
        # observation first, run.json last: list_runs only sees completed runs.
        _write_atomic(d / "observation.json", observation.model_dump_json(indent=2))
        _write_atomic(d / "verdict.json", record.verdict_report.model_dump_json(indent=2))
        _write_atomic(d / "run.json", record.model_dump_json(indent=2))
        self.record_judgment(record.run_id, record.verdict_report, source="run")
        return d

    def save_poc_files(self, run_id: str, files: dict[str, bytes]) -> Path:
        """The user's PoC beside its run (`poc/`), read-only; never run from here."""
        from .user_poc import clean_path

        root = self.run_dir(run_id) / "poc"
        for name, data in files.items():
            dest = root / clean_path(name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(0o444)
        return root

    # ---------------------------------------------------------------- verdict timeline

    def load_judgments(self, run_id: str) -> list[Judgment]:
        """The run's timeline, oldest first. Unreadable lines are skipped (the file is a log)."""
        path = self.run_dir(run_id) / JUDGMENTS
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out: list[Judgment] = []
        for line in lines:
            try:
                out.append(Judgment.model_validate_json(line))
            except ValidationError:
                continue
        return out

    def record_judgment(
        self,
        run_id: str,
        report: VerdictReport,
        *,
        source: JudgmentSource,
        saved: RunRecord | None = None,
    ) -> Judgment | None:
        """Append the judging to the timeline; returns the new line, or None if nothing was added.

        The same judge reaching the same result again adds nothing — opening a run's replay ten
        times is not ten judgings. A run saved before the timeline existed (`saved`) first gets a
        line for its stored verdict, so the replay has something to differ from.
        """
        lines = self.load_judgments(run_id)
        added: list[Judgment] = []
        if not lines and saved is not None and source == "replay":
            first = timeline.judge(
                saved.verdict_report, source="saved", now=saved.created_at, judge_id="rules@0"
            )
            added.append(first)
        previous = (lines + added)[-1] if (lines or added) else None
        current = timeline.judge(
            report, source=source, previous=previous, git_sha=timeline.current_git_sha()
        )
        duplicate = (
            previous is not None and previous.source != "saved" and previous.same_result(current)
        )
        if not duplicate:
            added.append(current)
        if added:
            path = self.run_dir(run_id) / JUDGMENTS
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                for j in added:
                    f.write(j.model_dump_json() + "\n")
        return None if duplicate else current

    def load_record(self, run_id: str) -> RunRecord:
        path = self._existing(run_id, "run.json")
        try:
            return RunRecord.model_validate_json(_read(path))
        except ValidationError as exc:
            raise RunStoreError(f"could not read run.json ({run_id}): {exc}") from exc

    def load_observation(self, run_id: str) -> Observation:
        path = self._existing(run_id, "observation.json")
        try:
            data = json.loads(_read(path))
        except json.JSONDecodeError as exc:
            raise RunStoreError(f"observation.json is corrupt ({run_id}): {exc}") from exc
        version = data.get("schema_version") if isinstance(data, dict) else None
        if version != 2:
            raise RunStoreError(
                f"observation.json: expected schema version 2, found {version!r} ({run_id})"
            )
        try:
            return Observation.model_validate(data)
        except ValidationError as exc:
            raise RunStoreError(f"observation.json is invalid ({run_id}): {exc}") from exc

    def list_runs(self) -> list[str]:
        """Runs whose save completed, newest first (by created_at)."""
        if not self.root.is_dir():
            return []
        stamped: list[tuple[str, str]] = []
        for run_json in self.root.glob("*/run.json"):
            try:
                created = json.loads(run_json.read_text(encoding="utf-8"))["created_at"]
            except (json.JSONDecodeError, KeyError, TypeError):
                continue
            stamped.append((str(created), run_json.parent.name))
        return [run_id for _, run_id in sorted(stamped, reverse=True)]

    def _existing(self, run_id: str, name: str) -> Path:
        path = self.run_dir(run_id) / name
        if not path.is_file():
            raise RunStoreError(f"Run not found: {run_id} (no {name}, store: {self.root})")
        return path


def _read(path: Path) -> str:
    """Read as UTF-8; an encoding or I/O error becomes a readable RunStoreError."""
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise RunStoreError(f"could not read {path.name} ({path.parent.name}): {exc}") from exc


def _write_atomic(path: Path, text: str) -> None:
    """Don't leave a half-written file: write to a temp file, then move it into place."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
