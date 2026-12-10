"""J1 judge panel: client, vote validation, majority, consent, recordings (no network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import CANARY, RESEARCHER_IP, TARGET_IP, ev, make_observation

from pyre import judge
from pyre.artifacts import EventKind, Observation, Role, Target
from pyre.models import ExploitOutcome, ThreatOutcome, Verdict
from pyre.verdict import verdict_from_observation


def _obs() -> Observation:
    return make_observation(
        events=[
            ev(
                Role.RESEARCHER,
                EventKind.FLOW,
                dst=f"{TARGET_IP}:80",
                data="GET /x HTTP/1.1\r\n\r\n",
            ),
            ev(
                Role.TARGET,
                EventKind.FLOW,
                dst=f"{RESEARCHER_IP}:5000",
                data=f"HTTP/1.1 200 OK\r\n\r\n{CANARY}",
            ),
            ev(Role.RESEARCHER, EventKind.FILE_OPEN, path="/home/alice/.ssh/id_rsa"),
        ]
    )


LOCAL = judge.JudgeConfig(name="local", base_url="http://127.0.0.1:11434/v1", model="qwen")
LAN = judge.JudgeConfig(name="lan", base_url="http://192.168.1.20:8000/v1", model="llama")
CLOUD = judge.JudgeConfig(
    name="cloud", base_url="https://openrouter.ai/api/v1", model="m", api_key_env="K"
)


class FakeTransport:
    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers  # model -> answer dict (or raw string)
        self.calls: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
        req = json.loads(body)
        self.calls.append((url, headers, req))
        ans = self.answers[req["model"]]
        content = ans if isinstance(ans, str) else json.dumps(ans)
        return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


def _vote(works: str, threat: str, cites: list[int] | None = None) -> dict[str, Any]:
    return {
        "works": works,
        "threat": threat,
        "confidence": 0.9,
        "citations": [1] if cites is None else cites,
        "rationale": "r",
    }


def test_local_endpoints_are_local() -> None:
    assert LOCAL.local and LAN.local and not CLOUD.local
    yac = judge.JudgeConfig(
        name="yac", base_url="http://127.0.0.1:8765/v1", model="council/x", cloud=True
    )
    assert not yac.local  # a local endpoint that forwards to cloud models needs consent


def test_request_uses_structured_output_and_the_view() -> None:
    t = FakeTransport({"qwen": _vote("hit", "hostile", [1, 2])})
    client = judge.OpenAICompatClient(transport=t)
    res = judge.judge_run("r1", _obs(), [LOCAL], client, consent=set())
    url, headers, body = t.calls[0]
    assert url == "http://127.0.0.1:11434/v1/chat/completions" and "Authorization" not in headers
    assert body["response_format"]["type"] == "json_schema"
    view = json.loads(body["messages"][1]["content"])
    assert [e["i"] for e in view["events"]] == [0, 1, 2]
    assert (
        "verdict" not in body["messages"][1]["content"]
    )  # the panel never sees the rules' verdict
    assert res.verdict is Verdict.TROJANIZED and res.votes[0].valid


def test_majority_and_tie() -> None:
    t = FakeTransport(
        {"a": _vote("hit", "safe"), "b": _vote("hit", "hostile"), "c": _vote("miss", "hostile")}
    )
    judges = [judge.JudgeConfig(name=n, base_url="http://localhost:1/v1", model=n) for n in "abc"]
    res = judge.judge_run("r", _obs(), judges, judge.OpenAICompatClient(transport=t), consent=set())
    assert (res.works, res.threat, res.verdict) == (
        ExploitOutcome.HIT,
        ThreatOutcome.HOSTILE,
        Verdict.TROJANIZED,
    )
    two = judge.judge_run(
        "r", _obs(), judges[:2], judge.OpenAICompatClient(transport=t), consent=set()
    )
    assert two.threat is ThreatOutcome.UNKNOWN and two.verdict is Verdict.INCONCLUSIVE  # 1-1 tie


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (_vote("hit", "safe", []), "no citations"),
        (_vote("hit", "safe", [7]), "do not exist"),
        ({"works": "maybe", "threat": "safe", "citations": [0]}, "maybe"),
        ("I think it works", "no JSON"),
    ],
)
def test_invalid_votes_are_rejected(answer: Any, error: str) -> None:
    t = FakeTransport({"qwen": answer})
    res = judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=t), consent=set()
    )
    [vote] = res.votes
    assert not vote.valid and error in (vote.error or "")
    assert res.verdict is Verdict.INCONCLUSIVE  # no valid vote → no panel decision


def test_fenced_json_is_accepted() -> None:
    t = FakeTransport({"qwen": "```json\n" + json.dumps(_vote("miss", "safe")) + "\n```"})
    res = judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=t), consent=set()
    )
    assert res.verdict is Verdict.INERT


def test_cloud_judge_needs_consent_and_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    t = FakeTransport({"m": _vote("hit", "safe")})
    client = judge.OpenAICompatClient(transport=t)
    res = judge.judge_run("r", _obs(), [CLOUD], client, consent=set())
    assert "without consent" in (res.votes[0].error or "") and t.calls == []
    monkeypatch.delenv("K", raising=False)
    res = judge.judge_run("r", _obs(), [CLOUD], client, consent={"cloud"})
    assert "K is not set" in (res.votes[0].error or "")
    monkeypatch.setenv("K", "secret")
    res = judge.judge_run("r", _obs(), [CLOUD], client, consent={"cloud"})
    assert res.votes[0].valid and t.calls[-1][1]["Authorization"] == "Bearer secret"


def test_recordings_replay_offline(tmp_path: Path) -> None:
    t = FakeTransport({"qwen": _vote("hit", "safe")})
    live = judge.OpenAICompatClient(recordings=tmp_path, transport=t)
    first = judge.judge_run("r", _obs(), [LOCAL], live, consent=set())
    assert len(list(tmp_path.glob("*.json"))) == 1

    def no_network(*_: Any) -> bytes:
        raise AssertionError("replay must not touch the network")

    replay = judge.OpenAICompatClient(recordings=tmp_path, mode="replay", transport=no_network)
    again = judge.judge_run("r", _obs(), [LOCAL], replay, consent=set())
    assert again.verdict is first.verdict is Verdict.LEGIT
    other = make_observation(events=[])
    missing = judge.judge_run("r", other, [LOCAL], replay, consent=set())
    assert "no recorded response" in (missing.votes[0].error or "")


def test_judges_config_and_panel_file(tmp_path: Path) -> None:
    cfg = tmp_path / "judges.yaml"
    cfg.write_text(
        "judges:\n  - {name: local, base_url: 'http://127.0.0.1:11434/v1', model: qwen}\n"
    )
    assert judge.load_judges(cfg) == [LOCAL]
    assert judge.load_judges(tmp_path / "missing.yaml") == []
    cfg.write_text("judges:\n  - {name: x}\n")
    with pytest.raises(judge.JudgeError, match="invalid judge config"):
        judge.load_judges(cfg)
    t = FakeTransport({"qwen": _vote("hit", "safe")})
    res = judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=t), consent=set()
    )
    judge.save_panel(res, tmp_path)
    assert judge.load_panel(tmp_path) == res
    assert judge.load_panel(tmp_path / "none") is None


def test_schema_is_bounded_to_the_run_and_the_request_is_capped() -> None:
    t = FakeTransport({"qwen": _vote("hit", "safe")})
    judge.judge_run("r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=t), consent=set())
    body = t.calls[0][2]
    cites = body["response_format"]["json_schema"]["schema"]["properties"]["citations"]
    # An unbounded integer array lets a grammar-constrained local model count upward forever.
    assert cites["maxItems"] == judge.MAX_CITATIONS
    assert (cites["items"]["minimum"], cites["items"]["maximum"]) == (0, 2)  # three events
    assert body["temperature"] == 0 and body["max_tokens"] == LOCAL.max_tokens


def test_role_is_added_to_the_instructions() -> None:
    t = FakeTransport({"qwen": _vote("hit", "safe")})
    skeptic = LOCAL.model_copy(update={"name": "skeptic", "role": "Skeptic. Direct evidence only."})
    client = judge.OpenAICompatClient(transport=t)
    judge.judge_run("r", _obs(), [LOCAL, skeptic], client, consent=set())
    plain, role = (c[2]["messages"][0]["content"] for c in t.calls)
    assert plain == judge.SYSTEM
    assert role.startswith(judge.SYSTEM) and role.endswith("Skeptic. Direct evidence only.")


def test_an_answer_cut_off_at_max_tokens_is_invalid() -> None:
    def cut(*_: Any) -> bytes:
        msg = {"content": '{"works": "hit", "citations": [0, 1, 2, 3'}
        return json.dumps({"choices": [{"message": msg, "finish_reason": "length"}]}).encode()

    res = judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=cut), consent=set()
    )
    assert "cut off at max_tokens" in (res.votes[0].error or "")


# The local panel of docs/judges.example.yaml (qwen3:14b in three roles, Ollama) on the five
# CVE-2021-41773 lab recordings, 2026-12-03. Replayed offline: no model is needed.
ROOT = Path(__file__).parent


@pytest.mark.parametrize("sample_id", ["legit", "inert", "trojanized", "malicious", "near-miss"])
def test_recorded_local_panel_agrees_with_the_rules(sample_id: str) -> None:
    obs = Observation.model_validate_json(
        (ROOT / "recordings" / "lab" / f"corpus-41773-{sample_id}.observation.json").read_text()
    )
    rules = verdict_from_observation(obs, Target(cve_id=obs.cve_id, verified_vulnerable=True))
    judges = judge.load_judges(ROOT.parent / "docs" / "judges.example.yaml")
    client = judge.OpenAICompatClient(recordings=ROOT / "recordings" / "judge", mode="replay")
    res = judge.judge_run(obs.run_id, obs, judges, client, consent=set())
    assert all(v.valid for v in res.votes), [v.error for v in res.votes]
    assert res.verdict is rules.verdict


def test_progress_lines_for_a_live_view() -> None:
    t = FakeTransport({"qwen": _vote("hit", "hostile", [0, 2])})
    lines: list[str] = []
    judge.judge_run(
        "r",
        _obs(),
        [LOCAL],
        judge.OpenAICompatClient(transport=t),
        consent=set(),
        progress=lines.append,
    )
    assert lines[0] == "local (qwen) is judging…"
    assert lines[1].startswith("local: works hit · threat hostile · cites 0, 2")


def test_replayed_votes_have_no_duration(tmp_path: Path) -> None:
    t = FakeTransport({"qwen": _vote("hit", "safe")})
    judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(recordings=tmp_path, transport=t)
    )
    replay = judge.OpenAICompatClient(recordings=tmp_path, mode="replay")
    res = judge.judge_run("r", _obs(), [LOCAL], replay, consent=set())
    assert replay.replayed and res.votes[0].seconds == 0.0


@pytest.mark.parametrize(
    ("raised", "hint"),
    [
        (
            judge.JudgeError("endpoint unreachable: [Errno 61] Connection refused"),
            "brew services start ollama",
        ),
        (judge.JudgeError("HTTP 404: model 'qwen' not found"), "ollama pull qwen"),
    ],
)
def test_common_local_failures_say_what_to_do(raised: Exception, hint: str) -> None:
    def fail(*_: Any) -> bytes:
        raise raised

    res = judge.judge_run(
        "r", _obs(), [LOCAL], judge.OpenAICompatClient(transport=fail), consent=set()
    )
    assert hint in (res.votes[0].error or "")
