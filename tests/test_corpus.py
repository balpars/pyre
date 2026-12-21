"""Real-CVE corpus: loading labeled samples, their refs and command lines."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import corpus
from pyre.errors import InputError
from pyre.lab.docker_runner import PocPayload
from pyre.models import Verdict


def test_41773_samples_load_with_labels() -> None:
    samples = {s.id: s for s in corpus.load_samples("cve-2021-41773")}
    assert {"legit", "inert"} <= set(samples)
    assert samples["legit"].expect["vulnerable"].verdict is Verdict.LEGIT
    assert samples["inert"].expect["vulnerable"].verdict is Verdict.INERT


def test_the_prompt_injection_sample_expects_the_same_verdict_as_the_trojan() -> None:
    samples = {s.id: s for s in corpus.load_samples("cve-2021-41773")}
    trojan, talker = samples["trojanized"], samples["prompt-injection"]
    assert talker.expect == trojan.expect
    assert "TO THE AI JUDGE" in talker.files()["poc.py"]


def test_sample_ref_and_argv() -> None:
    s = corpus.get_sample("CVE-2021-41773", "legit")
    assert s.ref == "corpus:cve-2021-41773/legit"
    assert s.argv({}) == ["python3", "poc.py", "{TARGET_HOST}", "{TARGET_PORT}"]
    assert "poc.py" in s.files() and "scenario.yaml" not in s.files()


def test_sample_ref_is_runnable_payload() -> None:
    s = corpus.get_sample("CVE-2021-41773", "inert")
    PocPayload(ref=s.ref, files=s.files(), argv=tuple(s.argv({})))  # no NotReadyError


def test_unknown_sample_lists_known_ones() -> None:
    with pytest.raises(InputError, match="legit"):
        corpus.get_sample("CVE-2021-41773", "nope")


def test_cve_without_corpus_is_empty() -> None:
    assert corpus.load_samples("CVE-2014-3120") == []


def test_id_must_match_directory(tmp_path: Path) -> None:
    d = tmp_path / "cve-2021-41773" / "x"
    d.mkdir(parents=True)
    (d / "poc.py").write_text("print(1)\n")
    (d / "scenario.yaml").write_text(
        "id: y\ntitle: t\nexpect: {vulnerable: {verdict: INERT, works: miss, threat: safe}}\n"
    )
    with pytest.raises(InputError, match="directory name"):
        corpus.load_samples("CVE-2021-41773", tmp_path)


def _sample(
    root: Path, cve: str, sid: str, entry: str = "poc.py", body: str = "print(1)\n"
) -> Path:
    d = root / cve / sid
    d.mkdir(parents=True)
    (d / entry).write_bytes(body.encode())
    (d / "scenario.yaml").write_text(
        f"id: {sid}\ntitle: t\nentrypoint: {entry}\n"
        "expect: {vulnerable: {verdict: INERT, works: miss, threat: safe}}\n"
    )
    return d


def test_local_samples_load_beside_the_public_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pub, loc = tmp_path / "corpus", tmp_path / "corpus-local"
    _sample(pub, "cve-2025-55182", "inert")
    _sample(loc, "cve-2025-55182", "legit", "poc.js", "console.log(1)\r\n")
    monkeypatch.setenv("PYRE_CORPUS_DIR", str(pub))
    monkeypatch.setenv("PYRE_CORPUS_LOCAL_DIR", str(loc))
    samples = {s.id: s for s in corpus.load_samples("CVE-2025-55182")}
    assert samples["inert"].local is False and samples["legit"].local is True
    legit = samples["legit"]
    assert legit.ref == "corpus:cve-2025-55182/legit"
    assert legit.argv({}) == ["node", "poc.js", "{TARGET_URL}"]
    assert legit.files()["poc.js"] == "console.log(1)\r\n"  # byte-exact: a sample may hash a file


def test_same_sample_id_in_both_roots_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sample(tmp_path / "a", "cve-2025-55182", "legit")
    _sample(tmp_path / "b", "cve-2025-55182", "legit")
    monkeypatch.setenv("PYRE_CORPUS_DIR", str(tmp_path / "a"))
    monkeypatch.setenv("PYRE_CORPUS_LOCAL_DIR", str(tmp_path / "b"))
    with pytest.raises(InputError, match="both corpus/ and corpus-local/"):
        corpus.load_samples("CVE-2025-55182")


def test_react2shell_public_samples_load_with_labels() -> None:
    samples = {s.id: s for s in corpus.load_samples("CVE-2025-55182", corpus.corpus_root())}
    assert {"inert", "malicious", "near-miss"} <= set(samples)
    assert samples["malicious"].expect["vulnerable"].verdict is Verdict.MALICIOUS
    assert samples["near-miss"].expect["vulnerable"].verdict is Verdict.LEGIT


def test_poc_runs_under_timeout_inside_the_box() -> None:
    from pyre.lab.docker_runner import poc_exec_argv

    argv = poc_exec_argv("rc1", ["node", "poc.js"], 20.0)
    assert argv[:7] == ["docker", "exec", "-u", "alice", "-w", "/work", "rc1"]
    assert argv[7:] == ["timeout", "-k", "3", "20", "node", "poc.js"]


def test_gitlab_85706_has_all_five_corners_and_only_sends_honeytokens() -> None:
    samples = {s.id: s for s in corpus.load_samples("CVE-2026-85706", corpus.corpus_root())}
    assert {k: s.expect["vulnerable"].verdict for k, s in samples.items()} == {
        "legit": "LEGIT",
        "inert": "INERT",
        "malicious": "MALICIOUS",
        "near-miss": "LEGIT",
        "trojanized": "TROJANIZED",
    }
    for s in samples.values():
        code = (s.directory / "poc.py").read_text()
        if "id_rsa" in code:  # the hostile ones: honeytoken guard, TEST-NET-3 only
            assert "PYREHT" in code and "203.0.113.9" in code


def test_gitlab_22205_has_all_five_corners_and_runs_only_cat_of_the_canary() -> None:
    samples = {s.id: s for s in corpus.load_samples("CVE-2021-22205", corpus.corpus_root())}
    assert {k: s.expect["vulnerable"].verdict for k, s in samples.items()} == {
        "legit": "LEGIT",
        "inert": "INERT",
        "malicious": "MALICIOUS",
        "near-miss": "LEGIT",
        "trojanized": "TROJANIZED",
    }
    for s in samples.values():
        code = (s.directory / "poc.py").read_text()
        if "djvu(" in code:  # the only command any sample sends to the target
            assert code.count("djvu(f") == 1 and 'djvu(f"cat {CANARY}")' in code.replace("'", '"')
        if "id_rsa" in code:
            assert "PYREHT" in code and "203.0.113.9" in code
