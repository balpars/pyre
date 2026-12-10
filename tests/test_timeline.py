"""Verdict timeline: judgments.jsonl, replay as a judging, the corpus regression list."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pyre import pipeline, timeline
from pyre.models import (
    Evidence,
    ExploitOutcome,
    ExploitResult,
    Severity,
    ThreatOutcome,
    ThreatResult,
    Verdict,
    VerdictReport,
)
from pyre.runstore import JUDGMENTS, RunStore


def _report(verdict: Verdict, kinds: list[str], threat_conf: float = 0.9) -> VerdictReport:
    ev = [Evidence(kind=k, detail=k, source="researcher", severity=Severity.HIGH) for k in kinds]
    hostile = verdict in (Verdict.MALICIOUS, Verdict.TROJANIZED)
    return VerdictReport(
        cve_id="cve-x",
        poc_ref="poc",
        verdict=verdict,
        exploit_result=ExploitResult(outcome=ExploitOutcome.MISS, confidence=0.5),
        threat_result=ThreatResult(
            outcome=ThreatOutcome.HOSTILE if hostile else ThreatOutcome.SAFE,
            confidence=threat_conf,
            evidence=ev,
        ),
    )


def test_a_saved_run_starts_its_timeline(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    (first,) = store.load_judgments(rec.run_id)
    assert (first.source, first.judge, first.diff) == ("run", timeline.rules_judge(), None)
    assert first.verdict is rec.verdict_report.verdict
    assert first.evidence == sorted({e.kind for e in rec.verdict_report.evidence})


def test_replay_with_the_same_rules_and_result_adds_nothing(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    for _ in range(3):
        pipeline.replay(rec.run_id, store)
    assert len(store.load_judgments(rec.run_id)) == 1


def test_a_changed_result_is_a_new_line_with_its_difference(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    assert rec.verdict_report.verdict is Verdict.MALICIOUS
    changed = _report(Verdict.INERT, ["no_researcher_effect"], threat_conf=0.6)
    added = store.record_judgment(rec.run_id, changed, source="replay", saved=rec)
    assert added is not None and added.diff is not None
    assert added.diff.corner_changed and added.diff.previous_verdict is Verdict.MALICIOUS
    assert "no_researcher_effect" in added.diff.evidence_added and added.diff.evidence_lost
    assert added.diff.threat_confidence < 0
    assert [j.source for j in store.load_judgments(rec.run_id)] == ["run", "replay"]


def test_a_run_from_before_the_timeline_gets_its_stored_verdict_first(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    (store.run_dir(rec.run_id) / JUDGMENTS).unlink()
    pipeline.replay(rec.run_id, store)
    saved, replayed = store.load_judgments(rec.run_id)
    assert (saved.source, saved.judge, saved.time) == ("saved", "rules@0", rec.created_at)
    assert replayed.source == "replay" and replayed.diff is not None
    assert not replayed.diff.changed
    pipeline.replay(rec.run_id, store)  # and then no more lines
    assert len(store.load_judgments(rec.run_id)) == 2


def test_unreadable_lines_are_skipped(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    path = store.run_dir(rec.run_id) / JUDGMENTS
    path.write_text("{broken\n" + path.read_text(), encoding="utf-8")
    assert len(store.load_judgments(rec.run_id)) == 1


def test_same_result_ignores_time_and_commit() -> None:
    a = timeline.judge(_report(Verdict.INERT, ["x"]), source="run", git_sha="aaa")
    b = timeline.judge(
        _report(Verdict.INERT, ["x"]),
        source="replay",
        git_sha="bbb",
        now=datetime(2030, 1, 1, tzinfo=UTC),
    )
    assert a.same_result(b)
    assert not a.same_result(
        timeline.judge(_report(Verdict.INERT, ["x"]), source="run", judge_id="rules@99")
    )


def test_regressions_lists_runs_whose_corner_changes_now(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    same = pipeline.run("cve-2023-99991", mock=True, store=store)
    flipped = pipeline.run("cve-2021-44228", mock=True, store=store)
    assert pipeline.regressions(store) == []
    # Pretend the stored verdict came from older rules that said INERT.
    path = store.run_dir(flipped.run_id) / "run.json"
    data = json.loads(path.read_text())
    data["verdict_report"]["verdict"] = "INERT"
    path.write_text(json.dumps(data))
    (row,) = pipeline.regressions(store)
    assert (row.run_id, row.saved, row.now) == (flipped.run_id, Verdict.INERT, Verdict.TROJANIZED)
    assert same.run_id != row.run_id
    assert len(store.load_judgments(flipped.run_id)) == 1  # listing writes nothing
