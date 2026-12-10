"""Catalog verifier in the lab: requests, payload, the real RunVariant and the cache (no lab)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest
from factories import CANARY, TARGET_IP, ev, make_observation

from pyre import net, target_builder
from pyre.artifacts import DetonationResult, EventKind, Role
from pyre.errors import NotReadyError
from pyre.lab import verify_run
from pyre.lab.shell import CommandResult
from pyre.models import ExploitOutcome as O

REC = Path(__file__).parent / "recordings" / "http"


def _plan() -> target_builder.TargetPlan:
    return target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))


def test_41773_verifier_reads_the_planted_canary() -> None:
    tp = _plan()
    assert tp.verifiable
    [req] = verify_run.verifier_requests(tp)
    assert req["method"] == "GET"
    assert req["path"].endswith("/pyre-canary/canary.txt") and "{canary}" not in req["path"]


@pytest.mark.parametrize(
    ("request_", "match"),
    [
        ({"method": "PUT", "path": "/x"}, "not allowed"),
        ({"method": "POST", "path": "/x"}, "needs multipart"),
        ({"method": "GET", "path": "/x", "multipart": [{"name": "a", "value": "b"}]}, "needs POST"),
        ({"method": "GET", "path": "/x", "form": [{"name": "a", "value": "b"}]}, "needs POST"),
        (
            {
                "method": "POST",
                "path": "/x",
                "form": [{"name": "a", "value": "b"}],
                "multipart": [{"name": "a", "value": "b"}],
            },
            "cannot be combined",
        ),
        ({"method": "POST", "path": "/x", "form": [{"name": "a&b", "value": "v"}]}, "invalid form"),
        ({"method": "GET", "path": "/x", "headers": {"Host": "evil"}}, "not allowed"),
        ({"method": "GET", "path": "/x", "headers": {"X-A": "a\r\nX-B: b"}}, "invalid value"),
        (
            {"method": "POST", "path": "/x", "multipart": [{"name": 'a"; x="', "value": "v"}]},
            "invalid multipart",
        ),
        ({"method": "GET", "path": "x"}, "invalid path"),
        ({"method": "GET", "path": "/a b"}, "invalid path"),
        ({"method": "GET", "path": "/a\r\nHost: evil"}, "invalid path"),
    ],
)
def test_bad_verifier_requests_rejected(request_: dict[str, Any], match: str) -> None:
    tp = _plan()
    assert tp.entry is not None
    tp.entry.verifier.requests = [request_]
    with pytest.raises(NotReadyError, match=match):
        verify_run.verifier_requests(tp)


def test_unset_verifier_has_no_requests() -> None:
    tp = _plan()
    assert tp.entry is not None
    tp.entry.verifier.status = "unset"
    with pytest.raises(NotReadyError, match="no verifier"):
        verify_run.verifier_requests(tp)


def test_payload_is_a_shipped_verifier() -> None:
    p = verify_run.verifier_payload(_plan())
    assert p.ref == "verifier:cve-2021-41773"
    assert p.argv[:4] == ("python3", "verifier_request.py", "{TARGET_HOST}", "{TARGET_PORT}")
    assert json.loads(p.argv[4])[0]["method"] == "GET"
    assert "http.client" in p.files["verifier_request.py"]


class FakeRunner:
    """Stands in for DockerRunner: the vulnerable variant leaks the canary, others don't."""

    calls: ClassVar[list[tuple[str, str]]] = []

    def __init__(self, shell: Any, tp: Any, *, variant: str, raw_root: Path, payload: Any) -> None:
        self.variant, self.payload = variant, payload

    def detonate(self, poc: Any, target: Any, *, run_id: str, sink: Any) -> DetonationResult:
        FakeRunner.calls.append((self.variant, poc.ref))
        events = []
        if self.variant == "vulnerable":
            events = [ev(Role.RESEARCHER, EventKind.FLOW, dst=f"{TARGET_IP}:80", data=CANARY)]
        return DetonationResult(observation=make_observation(events=events))


def test_run_variant_judges_from_telemetry(tmp_path: Path) -> None:
    FakeRunner.calls = []
    run = verify_run.make_run_variant(object(), tmp_path, runner_factory=FakeRunner)  # type: ignore[arg-type]
    tp = _plan()
    assert run(tp, "vulnerable")[0] is O.HIT
    assert run(tp, "patched")[0] is O.MISS
    assert FakeRunner.calls == [
        ("vulnerable", "verifier:cve-2021-41773"),
        ("patched", "verifier:cve-2021-41773"),
    ]


class DigestShell:
    def run(self, argv: Any, *, timeout: float = 60.0) -> CommandResult:
        return CommandResult(0, f"sha256:{argv[-1]}\n", "")


def test_verification_is_cached(tmp_path: Path) -> None:
    tp = _plan()
    ran: list[str] = []
    outcomes = {"vulnerable": O.HIT, "patched": O.MISS, "mitigated": O.MISS}

    def run_variant(_tp: Any, v: str) -> tuple[O, str]:
        ran.append(v)
        return outcomes[v], f"r-{v}"

    first = verify_run.verify_cached(tp, DigestShell(), tmp_path, run_variant=run_variant)  # type: ignore[arg-type]
    second = verify_run.verify_cached(tp, DigestShell(), tmp_path, run_variant=run_variant)  # type: ignore[arg-type]
    assert first.verified and second.verified
    assert ran == ["vulnerable", "patched", "mitigated"]  # the second call ran nothing
    assert len(list((tmp_path / verify_run.VERIFY_DIR).glob("*.json"))) == 1


def test_unknown_result_is_not_cached(tmp_path: Path) -> None:
    tp = _plan()

    def run_variant(_tp: Any, v: str) -> tuple[O, str]:
        return O.UNKNOWN, "r"

    res = verify_run.verify_cached(tp, DigestShell(), tmp_path, run_variant=run_variant)  # type: ignore[arg-type]
    assert res.status == "unverified"
    assert not (tmp_path / verify_run.VERIFY_DIR).exists()


def test_unverifiable_plan_runs_nothing(tmp_path: Path) -> None:
    tp = _plan()
    assert tp.entry is not None
    tp.entry.verifier.status = "unset"
    res = verify_run.verify_cached(tp, object(), tmp_path)  # type: ignore[arg-type]
    assert res.status == "unverified"


def _tp_with(requests: list[dict[str, Any]]) -> target_builder.TargetPlan:
    tp = _plan()
    assert tp.entry is not None
    tp.entry.verifier.requests = requests
    return tp


def test_a_multipart_part_can_be_a_file_upload() -> None:
    part = {"name": "file", "filename": "a.jpg", "content_type": "image/jpeg", "value": "x"}
    tp = _tp_with([{"method": "POST", "path": "/uploads/user", "multipart": [part]}])
    [req] = verify_run.verifier_requests(tp)
    assert req["multipart"][0]["filename"] == "a.jpg"
    bad_part = {"name": "f", "filename": 'a"b', "value": "x"}
    bad = _tp_with([{"method": "POST", "path": "/x", "multipart": [bad_part]}])
    with pytest.raises(NotReadyError, match="invalid filename"):
        verify_run.verifier_requests(bad)


def test_a_request_may_capture_one_value_for_later_requests() -> None:
    cap = {"name": "csrf", "pattern": 'content="([^"]+)"'}
    tp = _tp_with([{"method": "GET", "path": "/", "capture": cap}])
    [req] = verify_run.verifier_requests(tp)
    assert req["capture"] == cap
    for bad, match in [
        ({"name": "canary", "pattern": "(x)"}, "invalid capture name"),
        ({"name": "Bad-Name", "pattern": "(x)"}, "invalid capture name"),
        ({"name": "t", "pattern": "x"}, "exactly one group"),
        ({"name": "t", "pattern": "(a)(b)"}, "exactly one group"),
        ({"name": "t", "pattern": "(["}, "exactly one group"),
    ]:
        with pytest.raises(NotReadyError, match=match):
            verify_run.verifier_requests(_tp_with([{"method": "GET", "path": "/", "capture": bad}]))
    cookie = _tp_with([{"method": "GET", "path": "/", "headers": {"Cookie": "a=b"}}])
    with pytest.raises(NotReadyError, match="not allowed"):
        verify_run.verifier_requests(cookie)


def test_a_corpus_sample_can_be_the_verifier() -> None:
    # php2shell has no safe single request: a reviewed public exploit on its exact build is the
    # verifier. Here the 41773 `legit` sample stands in for it.
    from pyre import verify

    tp = _plan()
    assert tp.entry is not None
    before = verify.cache_key(tp, {})
    tp.entry.verifier = target_builder.VerifierSpec(status="defined", sample="legit")
    payload = verify_run.verifier_payload(tp)
    assert payload.ref == "corpus:cve-2021-41773/legit"
    assert payload.argv[:2] == ("python3", "poc.py") and "{TARGET_HOST}" in payload.argv
    assert "poc.py" in payload.files
    assert verify.cache_key(tp, {}) != before
    with pytest.raises(ValueError, match="not both"):
        target_builder.VerifierSpec(status="defined", sample="legit", requests=[{"path": "/"}])
