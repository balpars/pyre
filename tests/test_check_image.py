"""The check that runs before a lab image is published: small ext4 disks with planted secrets.

Every token here is made up. They are put together at run time so that no scanner (GitHub's or
ours) takes this file for a leak.
"""

from __future__ import annotations

import hashlib
import importlib.util
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]
MKE2FS = shutil.which("mke2fs", path="/opt/homebrew/opt/e2fsprogs/sbin:/usr/sbin:/sbin:/usr/bin")
needs_tools = pytest.mark.skipif(
    MKE2FS is None or shutil.which("qemu-img") is None, reason="needs e2fsprogs and qemu-img"
)

KEY = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA" * 4 + "\n"
TOKEN = "gh" + "p_" + "a1B2" * 9
ME = {"home folder of the build machine#0": b"/Users/someone-building"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_image", ROOT / "lab/image/check_image.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_image"] = mod
    spec.loader.exec_module(mod)
    return mod


ci = _load()


def _tree(root: Path) -> Path:
    """The smallest clean lab image."""
    files = {
        "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
        "etc/shadow": "root:*:20000:0:99999:7:::\n",
        "etc/machine-id": "uninitialized\n",
        "opt/pyre/image-info": "commit=abc\n",
        "var/log/syslog": "",
    }
    for name, text in files.items():
        _put(root, name, text)
    (root / "opt/pyre/wheels").mkdir()
    (root / "home").mkdir()
    return root


def _put(tree: Path, name: str, data: str) -> None:
    path = tree / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)


def _disk(tree: Path, out: Path) -> Path:
    assert MKE2FS
    subprocess.run(
        [MKE2FS, "-q", "-t", "ext4", "-b", "4096", "-d", str(tree), str(out), "32M"], check=True
    )
    return out


def _check(tree: Path, tmp_path: Path) -> tuple[list[str], int]:
    work = tmp_path / "work"
    work.mkdir()
    problems, accepted = ci.check(_disk(tree, tmp_path / "disk.img"), work, ME)
    return problems, accepted


@needs_tools
def test_a_clean_image_passes(tmp_path: Path) -> None:
    assert _check(_tree(tmp_path / "t"), tmp_path) == ([], 0)


PLANTED = [
    ("usr/share/x.pem", KEY, "/usr/share/x.pem: private key"),
    ("etc/app.conf", f"token={TOKEN}\n", "/etc/app.conf: GitHub token"),
    ("srv/a.txt", "https://bob:hunter2hunter2@example.com", "/srv/a.txt: password in a URL"),
    ("srv/b.txt", "cd /Users/someone-building/x", "/srv/b.txt: home folder of the build machine"),
    ("home/bob/.profile", "x", "/home/bob: a home folder is left"),
    ("root/.ssh/authorized_keys", "ssh-ed25519 AAAA", "/root/.ssh/authorized_keys: an ssh file"),
    ("root/.bash_history", "ls", "/root/.bash_history: history or credentials"),
    ("etc/ssh/ssh_host_ed25519_key", "x", "/etc/ssh/ssh_host_ed25519_key: an ssh host key"),
    ("etc/machine-id", "0123456789abcdef\n", "/etc/machine-id: the machine id is set"),
    ("etc/shadow", "root:$6$abc$def:1:::::\n", "/etc/shadow: a password hash is set"),
    ("var/log/auth.log", "login", "/var/log/auth.log: a log that is not empty"),
    ("var/lib/cloud/instance/user-data", "x", "/var/lib/cloud/instance: cloud-init state"),
    ("etc/pyre-lab", "x", "/etc/pyre-lab: the lab marker"),
    ("opt/pyre/wheels/pyre-0.1-py3-none-any.whl", "", "PYRE's own code is on the image"),
    (
        "root/.docker/config.json",
        '{"auths": {"ghcr.io": {"auth": "eA=="}}}',
        "/root/.docker/config.json: a registry login",
    ),
]


@needs_tools
@pytest.mark.parametrize(("name", "data", "expected"), PLANTED, ids=[p[0] for p in PLANTED])
def test_planted_data_is_found(tmp_path: Path, name: str, data: str, expected: str) -> None:
    tree = _tree(tmp_path / "t")
    _put(tree, name, data)
    problems, _ = _check(tree, tmp_path)
    assert any(expected in p for p in problems), problems
    # what was found is never repeated in the output
    assert not any(TOKEN in p or "hunter2" in p or "someone-building" in p for p in problems)


@needs_tools
def test_a_user_account_is_found(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "t")
    with (tree / "etc/passwd").open("a") as f:
        f.write("bob:x:1000:1000::/home/bob:/bin/bash\n")
    problems, _ = _check(tree, tmp_path)
    assert problems == ["/etc/passwd: a user account is left (uid 1000)"]


@needs_tools
def test_an_example_key_is_accepted_only_in_an_unchanged_package_file(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "t")
    _put(tree, "usr/share/doc/lib/example.pem", KEY)
    md5 = hashlib.md5(KEY.encode()).hexdigest()
    _put(tree, "var/lib/dpkg/info/lib.md5sums", f"{md5}  usr/share/doc/lib/example.pem\n")
    assert _check(tree, tmp_path) == ([], 1)

    other = tmp_path / "changed"
    other.mkdir()
    _put(tree, "usr/share/doc/lib/example.pem", KEY + "edited\n")
    problems, accepted = _check(tree, other)
    assert problems == ["/usr/share/doc/lib/example.pem: private key"] and accepted == 0


@needs_tools
def test_deleted_data_is_found(tmp_path: Path) -> None:
    disk = _disk(_tree(tmp_path / "t"), tmp_path / "disk.img")
    with disk.open("r+b") as f:  # a free block near the end: no file owns it
        f.seek(30 * 1024 * 1024)
        assert f.read(4096) == bytes(4096)
        f.seek(30 * 1024 * 1024)
        f.write(KEY.encode())
    problems, _ = ci.check(disk, tmp_path, ME)
    assert problems == ["deleted data or the filesystem journal: private key"]


@needs_tools
def test_wheels_are_opened(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "t")
    with zipfile.ZipFile(tree / "opt/pyre/wheels/x-1.whl", "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("x/build.txt", "/Users/someone-building/src " * 50)
    problems, _ = _check(tree, tmp_path)
    assert problems == ["/opt/pyre/wheels/x-1.whl (x/build.txt): home folder of the build machine"]


def test_header_lines_without_a_key_are_not_credentials() -> None:
    header = KEY.splitlines()[0].encode()
    assert ci.find_all(header + b"\x00" + b"other strings of a program", {}) == []
    assert [k for _, k in ci.find_all(KEY.encode(), {})] == ["private key"]
    escaped = KEY.replace("\n", "\\n").encode()  # a key inside a JSON string
    assert [k for _, k in ci.find_all(escaped, {})] == ["private key"]


def test_an_unreadable_image_counts_as_not_checked(tmp_path: Path) -> None:
    bad = tmp_path / "x.qcow2"
    bad.write_bytes(b"not an image")
    assert ci.main([str(bad)]) == 2
    assert ci.main([str(tmp_path / "missing.qcow2")]) == 2


def test_publish_stops_when_the_check_does_not_pass(tmp_path: Path) -> None:
    image = tmp_path / "pyre-lab-arm64-20260101.qcow2"
    image.write_bytes(b"not an image")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    cmd = ["bash", str(ROOT / "lab/image/publish.sh"), str(image), "lab-test", "--dry-run"]

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 1 and ".sha256 is missing" in res.stderr
    Path(f"{image}.sha256").write_text(f"{digest}  {image.name}\n")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 1 and "did not pass the check, nothing was uploaded" in res.stderr
    assert "dry run" not in res.stdout
