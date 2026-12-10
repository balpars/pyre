"""Optional model reading of the setup files: citations checked, status never touched."""

from __future__ import annotations

import json
from typing import Any

from pyre import setup_notes as sn
from pyre.context import CveContext
from pyre.judge import JudgeConfig, OpenAICompatClient
from pyre.setup_check import SetupFile, SetupReport

CONF = "# comment\nLoadModule cgid_module modules/mod_cgid.so\n<Directory />\n    Require all denied\n</Directory>\nInclude conf/extra/open.conf\n"
FILES = [SetupFile(name="httpd.conf", text=CONF)]
CTX = CveContext(
    cve_id="CVE-2021-41773", summary="path traversal", mitigations=["require all denied"]
)
REPORT = SetupReport(cve_id="CVE-2021-41773", status="mitigated", summary="", files=["httpd.conf"])
LOCAL = JudgeConfig(name="local", base_url="http://127.0.0.1:11434/v1", model="qwen3:14b")


def _client(answer: dict[str, Any], seen: list[dict[str, Any]] | None = None) -> OpenAICompatClient:
    def transport(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
        if seen is not None:
            seen.append(json.loads(body))
        msg = {"message": {"content": json.dumps(answer)}, "finish_reason": "stop"}
        return json.dumps({"choices": [msg]}).encode()

    return OpenAICompatClient(transport=transport)


def test_listing_numbers_real_lines_and_skips_comments() -> None:
    text, lines_of = sn.listing(FILES)
    assert "# comment" not in text and "    2 | LoadModule cgid_module" in text
    assert lines_of["httpd.conf"][5] == "Include conf/extra/open.conf"


def test_notes_with_a_wrong_quote_are_dropped() -> None:
    seen: list[dict[str, Any]] = []
    answer = {
        "notes": [
            {"file": "httpd.conf", "line": 6, "quote": "Include conf/extra/open.conf",
             "kind": "risk", "text": "may override the root block"},
            {"file": "httpd.conf", "line": 2, "quote": "Require all granted",
             "kind": "risk", "text": "made up"},
        ]
    }  # fmt: skip
    r = sn.read_setup(CTX, FILES, REPORT, LOCAL, _client(answer, seen))
    assert [n.where for n in r.notes] == ["httpd.conf:6"] and r.dropped == 1 and r.error is None
    sent = seen[0]["messages"][1]["content"]
    assert "status: mitigated" in sent and "    6 | Include conf/extra/open.conf" in sent


def test_a_cloud_model_needs_consent() -> None:
    cloud = JudgeConfig(name="cloud", base_url="https://api.example.com/v1", model="m")
    r = sn.read_setup(CTX, FILES, REPORT, cloud, _client({"notes": []}), consent=set())
    assert r.error and "consent" in r.error and r.notes == []


def test_a_broken_answer_is_an_error_not_an_exception() -> None:
    r = sn.read_setup(CTX, FILES, REPORT, LOCAL, _client({"notes": "nope"}))
    assert r.error and r.notes == []
