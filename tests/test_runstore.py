"""Run store: save/load, unique ids, events.jsonl, replay."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyre import pipeline
from pyre.errors import RunStoreError
from pyre.events import RunStarted, VerdictReady, parse_event
from pyre.models import Verdict
from pyre.runstore import RunStore


def test_save_and_load_roundtrip(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2021-44228", mock=True, store=store)
    run_dir = store.run_dir(rec.run_id)
    assert {p.name for p in run_dir.iterdir()} >= {
        "run.json",
        "observation.json",
        "verdict.json",
        "events.jsonl",
        "raw",
    }
    assert store.load_record(rec.run_id) == rec
    obs = store.load_observation(rec.run_id)
    assert obs.run_id == rec.run_id
    assert store.list_runs() == [rec.run_id]


def test_run_ids_unique_same_second(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    ids = {store.new_run_id("cve-2021-44228") for _ in range(50)}
    assert len(ids) == 50


def test_events_jsonl_written(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2014-3120", mock=True, store=store)
    lines = (store.run_dir(rec.run_id) / "events.jsonl").read_text(encoding="utf-8").splitlines()
    events = [parse_event(line) for line in lines]
    assert isinstance(events[0], RunStarted)
    assert isinstance(events[-1], VerdictReady)


def test_list_runs_newest_first(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    first = pipeline.run("cve-2099-00000", mock=True, store=store)
    second = pipeline.run("cve-2014-3120", mock=True, store=store)
    assert store.list_runs() == [second.run_id, first.run_id]


def test_run_id_path_traversal_rejected(tmp_path: Path) -> None:
    with pytest.raises(RunStoreError, match="invalid"):
        RunStore(tmp_path).load_record("../../etc")


def test_replay_matches_original(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2023-99991", mock=True, store=store)
    again = pipeline.replay(rec.run_id, store)
    assert again.verdict_report == rec.verdict_report
    assert again.verdict_report.verdict is Verdict.MALICIOUS


def test_replay_rejects_old_schema(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2021-44228", mock=True, store=store)
    path = store.run_dir(rec.run_id) / "observation.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["schema_version"] = 1
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RunStoreError, match="schema version 2"):
        pipeline.replay(rec.run_id, store)


def test_corrupt_observation_is_store_error(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2021-44228", mock=True, store=store)
    (store.run_dir(rec.run_id) / "observation.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(RunStoreError):
        store.load_observation(rec.run_id)


def test_unknown_run_id_error(tmp_path: Path) -> None:
    with pytest.raises(RunStoreError, match="not found"):
        RunStore(tmp_path).load_record("20990101T000000Z-cve-x-abcdef")


def test_default_respects_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYRE_RUNS_DIR", str(tmp_path / "elsewhere"))
    assert RunStore.default().root == tmp_path / "elsewhere"


@pytest.mark.parametrize("name", ["observation.json", "run.json"])
def test_non_utf8_file_is_store_error(tmp_path: Path, name: str) -> None:
    store = RunStore(tmp_path)
    rec = pipeline.run("cve-2021-44228", mock=True, store=store)
    (store.run_dir(rec.run_id) / name).write_bytes(bytes([0xFF, 0xFE]) + b"{")
    with pytest.raises(RunStoreError):
        pipeline.replay(rec.run_id, store)
