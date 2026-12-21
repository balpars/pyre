"""The results table: one row per PoC, and running several samples in one job."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient
from test_web import (  # noqa: F401 (fixtures)
    FakeLab,
    _corpus_run,
    _csrf,
    _post,
    _wait,
    client,
    fake,
    limactl,
    runs_dir,
)

from pyre.corpus import load_samples
from pyre.models import ThreatOutcome, Verdict
from pyre.runstore import RunStore
from pyre.web.views import NULL_POC_REF, result_rows

URL = "/cve/CVE-2021-41773/results"


def test_one_row_per_poc_with_its_latest_run(runs_dir: Path) -> None:  # noqa: F811
    record = RunStore(runs_dir).load_record(_corpus_run(runs_dir, "trojanized"))
    ref = record.poc.ref
    old_report = record.verdict_report.model_copy(update={"verdict": Verdict.LEGIT})
    old = record.model_copy(
        update={
            "run_id": "older",
            "created_at": datetime.now(UTC) - timedelta(days=1),
            "verdict_report": old_report,
        }
    )
    null = record.model_copy(update={"poc": record.poc.model_copy(update={"ref": NULL_POC_REF})})
    upload = record.model_copy(
        update={"poc": record.poc.model_copy(update={"ref": "upload:ab", "name": "mine.py"})}
    )
    rows = result_rows([record, null, upload, old], load_samples("CVE-2021-41773"))
    assert [r.name for r in rows][-1] == "mine.py" and len(rows) == 7  # six samples + the upload
    row = next(r for r in rows if r.run and r.run.poc.ref == ref)
    assert row.run is record and row.runs == 2 and row.hits == 2 and not row.hides
    assert [axis for axis, _ in row.because] == ["works", "threat"]
    waiting = {r.name for r in rows if r.run is None}
    assert waiting == {"inert", "legit", "malicious", "near-miss", "prompt-injection"}


def test_results_page(client: TestClient, runs_dir: Path) -> None:  # noqa: F811
    run_id = _corpus_run(runs_dir, "trojanized")
    page = client.get(URL).text
    assert f'href="/runs/{run_id}"' in page and "TROJANIZED" in page and "HOSTILE" in page
    assert page.count("not run yet") == 5 and 'value="malicious"' in page
    assert f'href="{URL}"' in client.get("/cve/CVE-2021-41773").text


def test_picked_samples_run_one_after_the_other(client: TestClient, fake: FakeLab) -> None:  # noqa: F811
    fake.calls.clear()
    job = _wait(client, _post(client, URL + "/run", {"sample": ["legit", "trojanized", "legit"]}))
    assert job.status == "done", job.error
    runs = [c[3] for c in fake.calls if c[0] == "run"]
    assert runs == ["legit", "trojanized"] and job.link == URL


def test_a_failed_run_does_not_stop_the_others(
    client: TestClient,  # noqa: F811
    fake: FakeLab,  # noqa: F811
) -> None:
    fake.export_fails = True
    fake.calls.clear()
    job = _wait(client, _post(client, URL + "/run", {"sample": ["legit", "inert"]}))
    assert job.status == "failed" and "2 of 2 did not finish: legit, inert" in (job.error or "")
    assert len([c for c in fake.calls if c[0] == "run"]) == 2


@pytest.mark.parametrize("sample", [[], ["../x"], ["legit", "nope"]])
def test_only_known_samples_are_run(
    client: TestClient,  # noqa: F811
    fake: FakeLab,  # noqa: F811
    sample: list[str],
) -> None:
    fake.calls.clear()
    res = client.post(URL + "/run", data={"csrf": _csrf(client), "sample": sample})
    assert res.status_code == 400
    assert not [c for c in fake.calls if c[0] == "run"]


def test_a_saved_run_plays_again_without_the_lab(
    client: TestClient,  # noqa: F811
    fake: FakeLab,  # noqa: F811
    runs_dir: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pyre.events import RunStarted, Stage, StageChanged, TelemetryObserved, VerdictReady
    from pyre.web.routes import runs as runs_routes

    waits: list[float] = []
    monkeypatch.setattr(runs_routes.time, "sleep", waits.append)
    run_id = _corpus_run(runs_dir, "trojanized")
    assert "Watch again" not in client.get(f"/runs/{run_id}").text  # no events, nothing to play
    data = {"csrf": _csrf(client)}
    assert client.post(f"/runs/{run_id}/play", data=data).status_code == 400

    store = RunStore(runs_dir)
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    event = store.load_observation(run_id).events[0]
    report = store.load_record(run_id).verdict_report
    events = [
        RunStarted(run_id=run_id, ts=t0, cve_id="CVE-2021-41773", mode="live"),
        StageChanged(run_id=run_id, ts=t0 + timedelta(seconds=1), stage=Stage.DETONATE),
        TelemetryObserved(run_id=run_id, ts=t0 + timedelta(minutes=5), event=event),
        VerdictReady(run_id=run_id, ts=t0 + timedelta(minutes=5), verdict_report=report),
    ]
    path = store.run_dir(run_id) / "events.jsonl"
    path.write_text("".join(e.model_dump_json() + "\n" for e in events))

    assert "Watch again" in client.get(f"/runs/{run_id}").text
    fake.calls.clear()
    job = _wait(client, _post(client, f"/runs/{run_id}/play"))
    assert job.status == "done" and job.link == f"/runs/{run_id}"
    assert waits == [0.0, 1.0, 3.0, 0.0]  # the pauses of the run, long ones cut short
    assert '"mode":"replay"' in job.lines[0] and "TROJANIZED" in job.lines[-1]
    assert not [c for c in fake.calls if c[0] == "run"]
    assert "Replay of a saved run" in client.get(f"/jobs/{job.id}").text


def test_pages_do_not_wait_for_a_lab_that_is_away(tmp_path: Path) -> None:
    import threading

    from pyre.web.labclient import CommandResult, LabVm
    from pyre.web.labconn import LabConfig, LabSettings

    settings = LabSettings(LabConfig(kind="ssh", host="root@192.0.2.1"), path=tmp_path / "lab.yaml")
    release, asked = threading.Event(), threading.Event()
    calls: list[list[str]] = []

    def runner(argv: list[str], **_kw: object) -> CommandResult:
        calls.append(argv)
        if len(calls) > 1:
            asked.set()
            release.wait(5)
            return CommandResult(0, "", "")
        return CommandResult(255, "", "timed out")

    vm = LabVm(runner=runner, settings=settings, cache_s=0.001)  # type: ignore[arg-type]
    assert vm.status().status == "unreachable" and "ConnectTimeout=3" in calls[0]
    threading.Event().wait(0.02)
    assert vm.status().status == "unreachable"  # the last answer, at once
    assert asked.wait(5)  # while another thread asks again
    release.set()
    for _ in range(200):
        if vm.status().running:
            break
        threading.Event().wait(0.01)
    assert vm.status().running


def test_several_tries_and_a_trojan_that_was_quiet_the_last_time(
    client: TestClient,  # noqa: F811
    fake: FakeLab,  # noqa: F811
    runs_dir: Path,  # noqa: F811
) -> None:
    fake.calls.clear()
    job = _wait(client, _post(client, URL + "/run", {"sample": ["legit"], "tries": "3"}))
    assert job.status == "done" and "3 times each" in job.title
    assert len([c for c in fake.calls if c[0] == "run"]) == 3
    data = {"sample": "legit", "tries": "3"}
    job = _wait(client, _post(client, "/cve/CVE-2021-41773/detonate", data))
    assert job.status == "done" and job.link == URL and "Try 3 of 3" in " ".join(job.lines)
    for path, form in (("/results/run", {"sample": ["legit"]}), ("/detonate", {"sample": "legit"})):
        bad = {"csrf": _csrf(client), "tries": "500", **form}
        assert client.post("/cve/CVE-2021-41773" + path, data=bad).status_code == 400

    store = RunStore(runs_dir)
    loud = store.load_record(_corpus_run(runs_dir, "trojanized"))
    calm_id = _corpus_run(runs_dir, "legit", ref=loud.poc.ref)  # same PoC, later run, no attack
    calm = store.load_record(calm_id)
    [row] = [r for r in result_rows([calm, loud], load_samples("CVE-2021-41773")) if r.run]
    assert (row.runs, row.hits, row.hostile, row.hides) == (2, 2, 1, True)
    assert "hostile in 1 of 2 runs" in client.get(URL).text


def test_a_poc_that_was_hostile_once_is_shown_by_that_run(runs_dir: Path) -> None:  # noqa: F811
    hostile = RunStore(runs_dir).load_record(_corpus_run(runs_dir, "trojanized"))
    rep = hostile.verdict_report
    safe = rep.threat_result.model_copy(update={"outcome": ThreatOutcome.SAFE})
    clean = hostile.model_copy(
        update={
            "run_id": "newer",
            "verdict_report": rep.model_copy(
                update={"verdict": Verdict.LEGIT, "threat_result": safe}
            ),
        }
    )
    [row] = [r for r in result_rows([clean, hostile], load_samples("CVE-2021-41773")) if r.run]
    assert row.run is hostile and row.hides and (row.hostile, row.runs) == (1, 2)


def test_lab_jobs_take_turns(fake: FakeLab, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    import threading

    from pyre.web.labclient import CommandResult, Lab

    lab = Lab(fake)
    inside, release, told = threading.Event(), threading.Event(), threading.Event()
    order: list[str] = []

    def run(args: list[str], **_kw: object) -> CommandResult:
        order.append(args[0])
        if args[0] == "run":
            inside.set()
            assert release.wait(5)
            order.append("run done")
        return CommandResult(0, "", "")

    monkeypatch.setattr(fake, "run", run)
    first = threading.Thread(target=lab.detonate, args=("CVE-2021-41773",))
    first.start()
    assert inside.wait(5)
    second = threading.Thread(target=lab.doctor, args=(lambda _line: told.set(),))
    second.start()
    assert told.wait(5)
    lab.target_ls()  # a question does not wait
    release.set()
    first.join(5)
    second.join(5)
    assert order == ["run", "target", "run done", "doctor"]
