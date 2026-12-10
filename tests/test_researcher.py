"""Researcher box: honeytoken generation, staging for planting, Tetragon file events."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pyre.lab import honeytokens, researcher, tetragon

REC = Path(__file__).parent / "recordings" / "tetragon"


def test_honeytokens_realistic_formats_and_unique_per_run() -> None:
    a, b = honeytokens.generate(), honeytokens.generate()
    assert re.fullmatch(r"AKIA[A-Z0-9]{16}", a.tokens["aws_access_key_id"])
    assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", a.tokens["github_token"])
    assert a.files["/home/alice/.ssh/id_rsa"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    assert a.env["GITHUB_TOKEN"] == a.tokens["github_token_env"]
    assert set(a.tokens.values()).isdisjoint(b.tokens.values())


def test_every_token_appears_in_some_planted_secret() -> None:
    hs = honeytokens.generate()
    blob = "\n".join(hs.files.values()) + "\n".join(hs.env.values())
    for name, token in hs.tokens.items():
        if name == "ssh_private_key":
            continue  # inside the base64 body; not in the raw text
        assert token in blob, name


def test_stage_permissions_like_a_real_home(tmp_path: Path) -> None:
    hs = honeytokens.generate()
    researcher.stage_honeytokens(hs, tmp_path / "s")
    home = tmp_path / "s" / "home" / "alice"
    assert oct((home / ".ssh").stat().st_mode)[-3:] == "700"
    assert oct((home / ".ssh" / "id_rsa").stat().st_mode)[-3:] == "600"
    assert oct((home / ".aws" / "credentials").stat().st_mode)[-3:] == "600"
    assert oct((home / ".gitconfig").stat().st_mode)[-3:] == "644"


def test_real_tetragon_file_event_is_parsed() -> None:
    events = tetragon.read_events((REC / "file_read.jsonl").read_text())
    assert tetragon.file_accesses(events[0]) == [("/home/alice/.ssh/id_rsa", tetragon.MAY_READ)]
    cid = events[0]["process_kprobe"]["process"]["docker"] + "0" * 33
    assert tetragon.find_file_access(events, cid, "/home/alice/.ssh/id_rsa") == [4]
    assert tetragon.find_file_access(events, "f" * 64, "/home/alice/.ssh/id_rsa") == []


def test_non_file_events_ignored() -> None:
    ev = json.loads('{"process_kprobe": {"function_name": "tcp_connect", "args": []}}')
    assert tetragon.file_accesses(ev) == []
