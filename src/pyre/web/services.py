"""Everything the web does on the host (Mac or Linux): calls the core directly (in-process).

No subprocess is opened to the CLI. Except for jobs that must run in the lab VM
(`labclient.py`), all data comes from here: CVE info, target plan, PoC search, run
store, recorded sample runs (mock) and replay.
"""

from __future__ import annotations

import io
import os
import shutil
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from functools import cache
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from .. import (
    code_review,
    corpus,
    judge,
    net,
    pipeline,
    setup_check,
    setup_notes,
    static_scan,
    target_builder,
    target_select,
    testbed,
    user_poc,
    vulners,
)
from .. import context as cve_context
from .. import poc_search as pocs
from .._fixtures import list_fixtures, load_fixture
from ..artifacts import Observation
from ..clean_check import CleanCheck
from ..code_review import CodeReview
from ..context import CveContext
from ..corpus import CorpusSample
from ..ctf import CHALLENGE_FILE, CTF_DIR, Challenge, check_id
from ..errors import InputError, PyreError
from ..events import PipelineEvent, parse_event
from ..judge import PanelResult
from ..lab.testbed_check import BringUpReport
from ..lab.testbed_run import ScenarioReport
from ..models import Verdict
from ..poc_search import SearchResult, Selection
from ..runstore import RunRecord, RunStore
from ..static_scan import CrossNote, StaticReport
from ..sweep import SweepResult
from ..timeline import Judgment, Regression

HOST_SIDE_FILES = ("panel.json", "code_review.json")  # the LLM add-ons run on the host
MAX_IMPORT_BYTES = 200 * 1024 * 1024
MAX_IMPORT_FILES = 500


@dataclass(frozen=True)
class Sample:
    """Recorded sample run (fixture): one for each of the four corners, for the demo."""

    name: str
    verdict: Verdict
    note: str
    poc_ref: str


@dataclass(frozen=True)
class RawFile:
    name: str
    size: int


class TestbedResult(BaseModel):
    """One testbed job from the web: level A checks or level B scenario runs."""

    kind: Literal["check", "run"]
    created_at: datetime
    checks: list[BringUpReport] = Field(default_factory=list)
    runs: list[ScenarioReport] = Field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.checks) and all(r.ok for r in self.runs)


class Local:
    """Work on the host that doesn't need the lab."""

    def __init__(self, runs_dir: Path | None = None) -> None:
        self.store = RunStore(runs_dir) if runs_dir else RunStore.default()

    # ------------------------------------------------------------------ CVE

    def context(self, cve: str) -> CveContext:
        return cve_context.gather(cve, net.make_fetcher())

    def plan(self, cve: str, ctx: CveContext | None = None) -> target_builder.TargetPlan:
        return target_builder.plan(cve, net.make_fetcher(), ctx=ctx)

    def setup_check(
        self, cve: str, files: list[setup_check.SetupFile], *, ask_model: bool = False
    ) -> tuple[setup_check.SetupReport, setup_notes.ModelReading | None]:
        """The user's own files against the CVE (in memory; only package names leave). With
        `ask_model`, the first configured model also reads them (notes beside the answer; local by
        default, a cloud model only with consent). The model never changes the answer."""
        fetcher = net.make_fetcher()
        ctx = cve_context.gather(cve, fetcher)
        report = setup_check.check(
            ctx,
            files,
            entry=target_builder.load_catalog_entry(ctx.cve_id),
            versions=target_select.RegistryVersions(fetcher),
        )
        if not ask_model:
            return report, None
        judges = judge.load_judges()
        if not judges:
            return report, setup_notes.ModelReading(
                reader="-",
                model="-",
                error="No model configured. Add one to ~/.config/pyre/judges.yaml "
                "(e.g. Ollama qwen3:14b) or set $PYRE_JUDGES.",
            )
        reading = setup_notes.read_setup(ctx, files, report, judges[0], judge.OpenAICompatClient())
        return report, reading

    def catalog_cves(self) -> list[str]:
        """CVEs with a target entry in the lab catalog (ready for real detonation)."""
        node = resources.files("pyre.catalog").joinpath("targets")
        names = [p.name for p in node.iterdir() if p.name.endswith(".yaml")]
        return sorted(n.removesuffix(".yaml").upper() for n in names)

    # ------------------------------------------------------------------ PoC

    def poc_search(self, cve: str) -> SearchResult:
        return pocs.search(cve, net.make_fetcher(), vulners_key=vulners.load_key())

    def selection(self, cve: str) -> Selection | None:
        return pocs.load_selection(cve)

    def save_selection(self, sel: Selection) -> None:
        pocs.save_selection(sel)

    # ------------------------------------------------------------------ runs

    def run_ids(self) -> list[str]:
        return self.store.list_runs()

    def records(self) -> list[RunRecord]:
        """All readable runs, newest first. Broken records are skipped."""
        out = []
        for rid in self.store.list_runs():
            try:
                out.append(self.store.load_record(rid))
            except PyreError:
                continue
        return out

    def record(self, run_id: str) -> RunRecord:
        return self.store.load_record(run_id)

    def observation(self, run_id: str) -> Observation | None:
        try:
            return self.store.load_observation(run_id)
        except PyreError:
            return None

    def events(self, run_id: str) -> list[PipelineEvent]:
        path = self.store.run_dir(run_id) / "events.jsonl"
        out: list[PipelineEvent] = []
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return out
        for line in lines:
            try:
                out.append(parse_event(line))
            except ValidationError:
                continue
        return out

    def raw_files(self, run_id: str) -> list[RawFile]:
        raw = self.store.run_dir(run_id) / "raw"
        if not raw.is_dir():
            return []
        return sorted(
            (RawFile(p.name, p.stat().st_size) for p in raw.iterdir() if p.is_file()),
            key=lambda f: f.name,
        )

    def clean_files(self, run_id: str) -> list[RawFile]:
        """The clean check exports of a run (`clean/`), if any."""
        d = self.store.run_dir(run_id) / "clean"
        if not d.is_dir():
            return []
        return sorted(
            (RawFile(p.name, p.stat().st_size) for p in d.iterdir() if p.is_file()),
            key=lambda f: f.name,
        )

    def clean_path(self, run_id: str, name: str) -> Path:
        if name not in {f.name for f in self.clean_files(run_id)}:
            raise InputError(f"no such export: {name!r}")
        return self.store.run_dir(run_id) / "clean" / name

    def clean_check(self, run_id: str) -> CleanCheck | None:
        path = self.store.run_dir(run_id) / "clean" / "check.json"
        if not path.is_file():
            return None
        return CleanCheck.model_validate_json(path.read_text(encoding="utf-8"))

    def panel(self, run_id: str) -> PanelResult | None:
        return judge.load_panel(self.store.run_dir(run_id))

    def run_panel(
        self, run_id: str, *, progress: Callable[[str], None] = lambda _line: None
    ) -> PanelResult:
        """The optional LLM panel on a stored run (host side). Never touches the rules verdict."""
        judges = judge.load_judges()
        if not judges:
            raise InputError(
                "No judges configured. Add them to ~/.config/pyre/judges.yaml or $PYRE_JUDGES."
            )
        result = judge.judge_run(
            run_id,
            self.store.load_observation(run_id),
            judges,
            judge.OpenAICompatClient(),
            progress=progress,
        )
        judge.save_panel(result, self.store.run_dir(run_id))
        return result

    def static(self, run_id: str) -> tuple[StaticReport, list[CrossNote]] | None:
        """Static scan of the run's PoC source and its cross-check; None if the source is not here."""
        rec = self.store.load_record(run_id)
        src = self._source(run_id, rec.poc.ref)
        if src is None:
            return None
        report = static_scan.scan_dir(src)
        return report, static_scan.cross_check(report, rec.verdict_report)

    def _source(self, run_id: str, poc_ref: str) -> Path | None:
        """The PoC's source on this machine: PYRE's own, or the user's saved with the run."""
        if poc_ref.startswith(user_poc.REF_PREFIX):
            d = self.store.run_dir(run_id) / "poc"
            return d if d.is_dir() else None
        return static_scan.source_dir(poc_ref)

    def code_review(self, run_id: str) -> CodeReview | None:
        return code_review.load(self.store.run_dir(run_id))

    def run_code_review(
        self, run_id: str, *, progress: Callable[[str], None] = lambda _line: None
    ) -> CodeReview:
        """Optional: the configured models read the PoC's source (host side). Changes nothing."""
        rec = self.store.load_record(run_id)
        src = self._source(run_id, rec.poc.ref)
        if src is None:
            raise InputError(f"The source of {rec.poc.ref} is not on this machine.")
        judges = judge.load_judges()
        if not judges:
            raise InputError(
                "No models configured. Add them to ~/.config/pyre/judges.yaml or $PYRE_JUDGES."
            )
        result = code_review.review(
            run_id,
            static_scan.read_dir(src),
            judges,
            judge.OpenAICompatClient(),
            progress=progress,
        )
        code_review.save(result, self.store.run_dir(run_id))
        return result

    # ------------------------------------------------------------------ CTF lab

    def challenges(self, run_id: str | None = None) -> list[tuple[str, Challenge]]:
        """(source run, challenge), newest first; only those of `run_id` if given."""
        pattern = f"{run_id or '*'}/{CTF_DIR}/*/{CHALLENGE_FILE}"
        out = []
        for path in self.store.root.glob(pattern):
            try:
                ch = Challenge.model_validate_json(path.read_text(encoding="utf-8"))
            except (OSError, ValidationError):
                continue
            out.append((path.parents[2].name, ch))
        return sorted(out, key=lambda rc: rc[1].created_at, reverse=True)

    def challenge(self, cid: str) -> tuple[str, Challenge]:
        check_id(cid)
        for run_id, ch in self.challenges():
            if ch.id == cid:
                return run_id, ch
        raise InputError(f"no such challenge: {cid}")

    def challenge_dir(self, cid: str) -> Path:
        run_id, _ = self.challenge(cid)
        return self.store.run_dir(run_id) / CTF_DIR / cid

    def challenge_text(self, cid: str, name: Literal["solve/WRITEUP.md", "solve/solve.py"]) -> str:
        path = self.challenge_dir(cid) / name
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    def challenge_archive(self, cid: str) -> bytes:
        """The challenge package as .tar.gz (the organizer's copy: flag and solve included)."""
        root = self.challenge_dir(cid)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for path in sorted(root.rglob("*")):
                rel = path.relative_to(root)
                if path.is_symlink() or not path.is_file() or rel.parts[0].startswith("."):
                    continue
                if rel.name == CHALLENGE_FILE:
                    continue  # PYRE's own record; challenge.yaml carries the same for people
                tar.add(path, arcname=f"{cid}/{rel.as_posix()}", recursive=False)
        return buf.getvalue()

    def corpus_samples(self, cve: str) -> list[CorpusSample]:
        try:
            return corpus.load_samples(cve)
        except PyreError:
            return []

    def raw_path(self, run_id: str, name: str) -> Path:
        """Only a file under `raw/` that appears in the list."""
        if name not in {f.name for f in self.raw_files(run_id)}:
            raise InputError(f"no such artifact: {name!r}")
        return self.store.run_dir(run_id) / "raw" / name

    def replay(self, run_id: str) -> RunRecord:
        return pipeline.replay(run_id, self.store)

    def judgments(self, run_id: str) -> list[Judgment]:
        """The run's verdict timeline, oldest first."""
        return self.store.load_judgments(run_id)

    def regressions(self) -> list[Regression]:
        """Stored runs whose corner changes under the current checks."""
        return pipeline.regressions(self.store)

    # ------------------------------------------------------------------ samples

    def samples(self) -> list[Sample]:
        return list(_samples())

    def play_sample(self, name: str) -> RunRecord:
        if name not in list_fixtures():
            raise InputError(f"unknown sample: {name!r}")
        return pipeline.run(name, mock=True, store=self.store)

    # ------------------------------------------------------------------ testbed

    def testbed_apps(self) -> list[testbed.TestbedApp]:
        return testbed.load_apps()

    # ------------------------------------------------------------------ version sweep

    def _sweep_file(self, cve: str) -> Path:
        # Under _sweep/ (no run.json inside): never listed as a run.
        return self.store.root / "_sweep" / f"{cve_context.normalize_cve(cve).lower()}.json"

    def save_sweep(self, result: SweepResult) -> None:
        path = self._sweep_file(result.cve_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    def sweep(self, cve: str) -> SweepResult | None:
        """The latest version sweep for the CVE, if one was run."""
        path = self._sweep_file(cve)
        if not path.is_file():
            return None
        try:
            return SweepResult.model_validate_json(path.read_text(encoding="utf-8"))
        except ValueError:
            return None

    def testbed_scenarios(self) -> list[testbed.TestbedScenario]:
        return testbed.load_scenarios()

    @property
    def _testbed_dir(self) -> Path:
        return self.store.root / "_testbed"  # no run.json inside: never listed as a run

    def save_testbed(self, result: TestbedResult) -> None:
        self._testbed_dir.mkdir(parents=True, exist_ok=True)
        stamp = result.created_at.strftime("%Y%m%dT%H%M%S%fZ")
        (self._testbed_dir / f"{result.kind}-{stamp}.json").write_text(result.model_dump_json())

    def latest_testbed(self, kind: Literal["check", "run"]) -> TestbedResult | None:
        files = (
            sorted(self._testbed_dir.glob(f"{kind}-*.json")) if self._testbed_dir.is_dir() else []
        )
        for f in reversed(files):
            try:
                return TestbedResult.model_validate_json(f.read_text())
            except (OSError, ValidationError):
                continue
        return None

    # ------------------------------------------------------------------ import lab run

    def import_run(self, archive: bytes, run_id: str) -> str:
        """Import the lab's `export-run` tar into the store. Only `<run_id>/` entries allowed."""
        if len(archive) > MAX_IMPORT_BYTES:
            raise PyreError("run archive is too large")
        dest = self.store.run_dir(run_id)
        self.store.root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=".import-", dir=self.store.root))
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
                members = tar.getmembers()
                if len(members) > MAX_IMPORT_FILES:
                    raise PyreError("run archive has too many files")
                for m in members:
                    path = PurePosixPath(m.name)
                    parts = path.parts
                    if (
                        not parts
                        or path.is_absolute()
                        or parts[0] != run_id
                        or ".." in parts
                        or not (m.isfile() or m.isdir())
                    ):
                        raise PyreError(f"unexpected entry in run archive: {m.name!r}")
                tar.extractall(tmp, filter="data")
            src = tmp / run_id
            if not (src / "run.json").is_file():
                raise PyreError("run archive has no run.json")
            if dest.exists():
                for name in HOST_SIDE_FILES:  # written on the host, not in the lab's copy
                    if (dest / name).is_file() and not (src / name).exists():
                        shutil.copy2(dest / name, src / name)
                shutil.rmtree(dest)
            os.replace(src, dest)
        except tarfile.TarError as exc:
            raise PyreError(f"run archive could not be read: {exc}") from exc
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return run_id


@cache
def _samples() -> tuple[Sample, ...]:
    """Each fixture's verdict is found by running it without saving (milliseconds)."""
    out = []
    for name in list_fixtures():
        data = load_fixture(name)
        rec = pipeline.run(name, mock=True)
        note = str(data.get("_note", ""))
        out.append(
            Sample(
                name=name,
                verdict=rec.verdict_report.verdict,
                note=note.split(":", 1)[1].strip() if ":" in note[:40] else note,
                poc_ref=rec.poc.ref,
            )
        )
    order = [
        Verdict.LEGIT,
        Verdict.TROJANIZED,
        Verdict.INERT,
        Verdict.MALICIOUS,
        Verdict.INCONCLUSIVE,
    ]
    return tuple(sorted(out, key=lambda s: (order.index(s.verdict), s.name)))
