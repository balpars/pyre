"""The user's own PoC: unpacking under the quarantine rules, the stdin model, the lab payload."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from pyre import pipeline, user_poc
from pyre.errors import InputError, PyreError
from pyre.lab.docker_runner import PocPayload
from pyre.user_poc import UserPoc


def _zip(entries: dict[str, bytes], *, link: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if link:
            info = zipfile.ZipInfo(link)
            info.external_attr = 0o120777 << 16  # a symlink
            zf.writestr(info, "/etc/passwd")
    return buf.getvalue()


def _tar(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_plain_files_keep_their_names() -> None:
    files = user_poc.unpack([("exploit.py", b"print(1)"), ("C:\\x\\requirements.txt", b"requests")])
    assert files == {"exploit.py": b"print(1)", "requirements.txt": b"requests"}


def test_a_github_zip_loses_its_top_directory_and_metadata() -> None:
    data = _zip(
        {
            "poc-main/exploit.py": b"x",
            "poc-main/lib/util.py": b"y",
            "poc-main/.git/config": b"[core]",
            "__MACOSX/poc-main/._exploit.py": b"",
        }
    )
    assert user_poc.unpack([("poc-main.zip", data)]) == {"exploit.py": b"x", "lib/util.py": b"y"}


def test_a_tarball_is_unpacked() -> None:
    assert user_poc.unpack([("p.tar.gz", _tar({"a/run.sh": b"#!/bin/sh\n"}))]) == {
        "run.sh": b"#!/bin/sh\n"
    }


@pytest.mark.parametrize(
    "upload",
    [
        ("p.zip", _zip({"../../etc/cron.d/x": b"x"})),
        ("p.zip", _zip({"/etc/x": b"x"})),
        ("p.zip", _zip({"ok.py": b"x"}, link="evil")),
        ("p.tar.gz", _tar({"../x": b"x"})),
        ("p.zip", b"not a zip"),
    ],
)
def test_archives_that_leave_the_poc_or_hold_links_are_refused(upload: tuple[str, bytes]) -> None:
    with pytest.raises(InputError):
        user_poc.unpack([upload])


def test_size_and_count_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(user_poc, "MAX_FILES", 2)
    with pytest.raises(InputError, match="more than 2 files"):
        user_poc.unpack([("a", b""), ("b", b""), ("c", b"")])
    monkeypatch.setattr(user_poc, "MAX_FILE_BYTES", 4)
    with pytest.raises(InputError, match="larger than"):
        user_poc.unpack([("a", b"12345")])
    with pytest.raises(InputError):
        user_poc.unpack([("a", b"1"), ("a", b"2")])  # the same name twice


def test_a_directory_is_read_without_following_links(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir()
    (tmp_path / "exploit.py").write_text("x")
    (tmp_path / "lib" / "u.py").write_text("y")
    assert user_poc.read_dir(tmp_path) == {"exploit.py": b"x", "lib/u.py": b"y"}
    (tmp_path / "key").symlink_to("/etc/hostname")
    with pytest.raises(InputError, match="not a regular file"):
        user_poc.read_dir(tmp_path)


def test_the_stdin_model_round_trips_and_checks_itself() -> None:
    poc = UserPoc.build(
        {"exploit.py": b"print(1)", "x.jar": b"PK\x03\x04\xff"},
        "python3 exploit.py --url '{TARGET_URL}'",
        name="exploit.py",
        listeners=[4444, 4444],
    )
    again = UserPoc.model_validate_json(poc.model_dump_json())
    assert again.blobs()["x.jar"] == b"PK\x03\x04\xff"  # binaries survive the trip
    assert again.argv() == ["python3", "exploit.py", "--url", "{TARGET_URL}"]
    assert again.ref == poc.ref and again.ref.startswith("upload:") and len(again.ref) == 19
    assert again.listeners == [4444] and again.language() == "python" and again.uses_target()
    bad = json.loads(poc.model_dump_json())
    for change in (
        {"files": {"../x": "eA=="}},
        {"files": {"x": "not base64!"}},
        {"files": {}},
        {"command": "python3 x.py\nrm -rf /"},
        {"command": "'unclosed"},
        {"timeout_s": 3600},
        {"listeners": [70000]},
    ):
        with pytest.raises((ValidationError, InputError)):
            UserPoc.model_validate({**bad, **change})


def test_language_from_the_command() -> None:
    def lang(cmd: str) -> str | None:
        return UserPoc.build({"x": b""}, cmd).language()

    assert lang("node poc.js {TARGET_HOST}") == "javascript"
    assert lang("java -jar exploit.jar") == "java"
    assert lang("./run.sh") == "shell"
    assert lang("./a.out") is None


def test_the_payload_takes_upload_refs_and_bytes() -> None:
    poc = UserPoc.build({"x.bin": b"\x7fELF\x00"}, "./x.bin {TARGET_URL}")
    payload = PocPayload(ref=poc.ref, files=poc.blobs(), argv=tuple(poc.argv()))
    assert payload.files["x.bin"] == b"\x7fELF\x00"
    with pytest.raises(PyreError):
        PocPayload(ref="https://github.com/x/y", files={}, argv=("true",))  # fetched: locked


def test_one_poc_per_run() -> None:
    poc = UserPoc.build({"x.py": b""}, "python3 x.py")
    with pytest.raises(PyreError, match="Choose one"):
        pipeline.run("CVE-2021-41773", sample="legit", user_poc=poc)
    with pytest.raises(PyreError, match="replays recorded"):
        pipeline.run("CVE-2021-41773", mock=True, user_poc=poc)
