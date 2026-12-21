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
from pyre.models import Verdict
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
    assert [r.name for r in rows][-1] == "mine.py" and len(rows) == 6  # five samples + the upload
    row = next(r for r in rows if r.run and r.run.poc.ref == ref)
    assert row.run is record and row.runs == 2 and row.mixed
    assert [axis for axis, _ in row.because] == ["works", "threat"]
    assert {r.name for r in rows if r.run is None} == {"inert", "legit", "malicious", "near-miss"}


def test_results_page(client: TestClient, runs_dir: Path) -> None:  # noqa: F811
    run_id = _corpus_run(runs_dir, "trojanized")
    page = client.get(URL).text
    assert f'href="/runs/{run_id}"' in page and "TROJANIZED" in page and "HOSTILE" in page
    assert page.count("not run yet") == 4 and 'value="malicious"' in page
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
