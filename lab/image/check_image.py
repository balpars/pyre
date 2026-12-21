#!/usr/bin/env python3
"""Checks that a prebuilt lab image holds no credentials and nothing of the person who built it.

    python3 lab/image/check_image.py dist/lab-image/pyre-lab-arm64-<date>.qcow2

build.sh runs it on every image it makes and publish.sh runs it again right before an upload: an
image that does not pass is never published. Exit code 0 = clean, 1 = something found, 2 = the check
could not run (which also blocks publishing). It only reads the image and needs no root:
`qemu-img` turns the image into a raw disk, `debugfs` (e2fsprogs) reads its filesystems.

Three parts:

1. Every byte of the disk, deleted data included, is searched for credentials (private keys, API
   tokens, passwords in URLs) and for strings of this machine and its user: home paths, host name,
   git email, ssh public keys, values of secret-looking environment variables, and each line of
   ~/.config/pyre/image-check.txt (your own list: a name, a phone number, an employer). Public
   packages ship example keys, so a match is accepted only when it sits in a file that is byte for
   byte what a Debian or Python package on the image installed (its recorded checksum matches).
2. Places that hold identity or credentials must be empty: home folders, ssh keys and host keys,
   password hashes, machine id, cloud-init state, shell history, registry logins, logs, containers.
3. The Python wheels, which are compressed, are opened and searched for this machine's strings.

What it prints never contains the matched value, only the kind and the place.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

CHUNK = 64 << 20
OVERLAP = 4096
EXTRA_STRINGS = Path.home() / ".config" / "pyre" / "image-check.txt"
SECRET_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY", re.IGNORECASE)
_EOL = rb"(?:\r?\n|\\n|\\r\\n)"

# kind -> (fixed strings to look for, what must follow from there). Looking for a fixed string first
# is many times faster than one large expression over the whole disk.
# A private key counts with its key material: programs that only know the header line are fine.
CREDENTIALS: dict[str, tuple[tuple[bytes, ...], bytes]] = {
    "private key": (
        (b"-----BEGIN ",),
        rb"-----BEGIN (?:[A-Z]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----[ \t\"',]*" + _EOL
        + rb"(?:[ \t\"']*[A-Za-z-]+: [^\n]{0,120}\n|[ \t\"']*\r?\n){0,4}"
        + rb"[ \t\"']*[A-Za-z0-9+/=]{40}",
    ),
    "GitHub token": (
        (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"),
        rb"gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60}",
    ),
    "GitLab token": ((b"glpat-",), rb"glpat-[A-Za-z0-9_-]{20}"),
    "AWS access key": ((b"AKIA", b"ASIA"), rb"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "LLM API key": ((b"sk-ant-", b"sk-proj-"), rb"sk-(?:ant|proj)-[A-Za-z0-9_-]{20}"),
    "Slack token": (
        (b"xoxa-", b"xoxb-", b"xoxp-", b"xoxr-", b"xoxs-"),
        rb"xox[abprs]-[A-Za-z0-9-]{20}",
    ),
    "Google API key": ((b"AIza",), rb"AIza[A-Za-z0-9_-]{35}"),
    "package registry token": (
        (b"npm_", b"pypi-AgE", b"dckr_pat_"),
        rb"npm_[A-Za-z0-9]{36}|pypi-AgE[A-Za-z0-9_-]{40}|dckr_pat_[A-Za-z0-9_-]{20}",
    ),
    "Hugging Face token": ((b"hf_",), rb"hf_[A-Za-z0-9]{34}"),
    "signed web token": (
        (b"eyJhbGciOi",),
        rb"eyJhbGciOi[A-Za-z0-9_-]{10,200}\.eyJ[A-Za-z0-9_-]{10}",
    ),
    "password in a URL": (
        (b"://",),
        rb"://[A-Za-z0-9._-]{2,40}:[^\s/:@\"'<>{}$%\x00-\x1f\x7f-\xff]{6,60}@[A-Za-z0-9]",
    ),
}


class CheckError(Exception):
    """The check could not be carried out; the image counts as not checked."""


@dataclass(frozen=True)
class Hit:
    offset: int
    kind: str


# ------------------------------------------------------------------ what to look for


def machine_strings() -> dict[str, bytes]:
    """Strings of this machine and its user, by kind. Short ones would match everywhere."""
    user = getpass.getuser()
    host = socket.gethostname().split(".")[0]
    found: list[tuple[str, str]] = [
        ("home folder of the build machine", f"/Users/{user}"),
        ("home folder of the build machine", f"/home/{user}"),
        ("build machine's user name", f"{user}.linux"),
        ("build machine's user name", f"{user}.guest"),
        ("build machine's host name", host),
    ]
    for args in (["config", "user.email"], ["config", "--global", "user.email"]):
        res = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
        found.append(("git email", res.stdout.strip()))
    home = Path.home()
    for pub in [home / ".lima/_config/user.pub", *sorted((home / ".ssh").glob("*.pub"))]:
        parts = pub.read_text(errors="replace").split() if pub.is_file() else []
        if len(parts) >= 2:
            found.append(("ssh public key of the build machine", parts[1][:60]))
    for name, value in os.environ.items():
        if SECRET_ENV.search(name) and len(value) >= 12:
            found.append((f"value of ${name}", value))
    if EXTRA_STRINGS.is_file():
        for line in EXTRA_STRINGS.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                found.append(("a string from image-check.txt", line.strip()))
    out: dict[str, bytes] = {}
    for kind, text in found:
        if len(text) >= 6 and text.encode() not in out.values():
            out[f"{kind}#{len(out)}"] = text.encode()
    return out


def find_all(data: bytes, strings: dict[str, bytes]) -> list[tuple[int, str]]:
    """(position, kind) of every credential and every machine string in `data`."""
    out: list[tuple[int, str]] = []
    needles = [(kind, a, re.compile(rx)) for kind, (fixed, rx) in CREDENTIALS.items() for a in fixed]
    needles += [(kind.split("#")[0], text, re.compile(b"")) for kind, text in strings.items()]
    for kind, fixed_text, rx in needles:
        pos = data.find(fixed_text)
        while pos >= 0:
            if rx.match(data, pos):
                out.append((pos, kind))
            pos = data.find(fixed_text, pos + 1)
    return sorted(out)


# ------------------------------------------------------------------ the raw disk


def data_ranges(path: Path) -> list[int]:
    """Start offsets of the chunks that hold data (the disk is mostly a hole)."""
    size = path.stat().st_size
    out: list[int] = []
    with path.open("rb") as f:
        pos = 0
        while pos < size:
            try:
                pos = os.lseek(f.fileno(), pos, os.SEEK_DATA)
            except OSError:
                break  # nothing but a hole up to the end
            start = pos // CHUNK * CHUNK
            out.append(start)
            pos = start + CHUNK
    return out


def _scan_chunk(job: tuple[str, int, dict[str, bytes]]) -> list[Hit]:
    path, start, strings = job
    with open(path, "rb") as f:
        f.seek(start)
        data = f.read(CHUNK + OVERLAP)
    return [Hit(start + pos, kind) for pos, kind in find_all(data, strings) if pos < CHUNK]


def scan(path: Path, strings: dict[str, bytes]) -> list[Hit]:
    jobs = [(str(path), start, strings) for start in data_ranges(path)]
    if len(jobs) < 3:
        return [hit for job in jobs for hit in _scan_chunk(job)]
    workers = max(1, min(8, (os.cpu_count() or 2) - 1))
    with ProcessPoolExecutor(workers) as pool:
        return [hit for hits in pool.map(_scan_chunk, jobs) for hit in hits]


def partitions(raw: Path) -> list[tuple[int, int]]:
    """(start, end) in bytes of each GPT partition; the whole file when it holds one filesystem."""
    with raw.open("rb") as f:
        f.seek(512)
        head = f.read(512)
        if head[:8] != b"EFI PART":
            return [(0, raw.stat().st_size)]
        table, count, size = struct.unpack_from("<QII", head, 72)
        f.seek(table * 512)
        entries = f.read(count * size)
    out = []
    for i in range(count):
        entry = entries[i * size : (i + 1) * size]
        if entry[:16] != bytes(16):
            first, last = struct.unpack_from("<QQ", entry, 32)
            out.append((first * 512, (last + 1) * 512))
    return sorted(out)


# ------------------------------------------------------------------ files on the disk


def find_debugfs() -> str:
    for cand in ("debugfs", "/opt/homebrew/opt/e2fsprogs/sbin/debugfs", "/usr/sbin/debugfs", "/sbin/debugfs"):  # fmt: skip
        found = shutil.which(cand)
        if found:
            return found
    raise CheckError("debugfs is missing (macOS: brew install e2fsprogs)")


@dataclass(frozen=True)
class Entry:
    name: str
    inode: int
    is_dir: bool
    size: int


class Ext4:
    """Reads one ext4 filesystem inside the raw disk with debugfs (read-only)."""

    def __init__(self, raw: Path, start: int, tmp: Path) -> None:
        self.start = start
        self.tmp = tmp
        self.device = f"{raw}?offset={start}"
        self.debugfs = find_debugfs()
        with raw.open("rb") as f:
            f.seek(start + 1024)
            sb = f.read(1024)
        self.ok = sb[56:58] == b"\x53\xef"
        self.block = 1024 << struct.unpack_from("<I", sb, 24)[0] if self.ok else 0

    def run(self, commands: list[str]) -> str:
        script = self.tmp / "debugfs.cmd"
        script.write_text("\n".join(commands) + "\n", encoding="utf-8")
        res = subprocess.run(
            [self.debugfs, "-f", str(script), self.device],
            capture_output=True, encoding="utf-8", errors="replace", check=False,
        )  # fmt: skip
        if res.returncode != 0:
            raise CheckError(f"debugfs failed: {res.stderr.strip()[-300:]}")
        return res.stdout

    def ls(self, path: str) -> list[Entry]:
        out = []
        for line in self.run([f'ls -p "{path}"']).splitlines():
            # /inode/mode/uid/gid/name/size/
            m = re.fullmatch(r"/(\d+)/(\d{6})/\d+/\d+/(.*)/(\d*)/", line)
            if m and m[1] != "0" and m[3] not in (".", ".."):
                out.append(Entry(m[3], int(m[1]), m[2].startswith("04"), int(m[4] or 0)))
        return out

    def read_many(self, files: list[str]) -> dict[str, bytes]:
        """Contents by path or `<inode>`; a file that is not there is left out."""
        folder = Path(tempfile.mkdtemp(dir=self.tmp))
        self.run([f'dump "{name}" {folder}/{i}' for i, name in enumerate(files)])
        out = {}
        for i, name in enumerate(files):
            if (folder / str(i)).is_file():
                out[name] = (folder / str(i)).read_bytes()
        shutil.rmtree(folder)
        return out

    def read(self, path: str) -> bytes:
        return self.read_many([path]).get(path, b"")

    def owners(self, offsets: list[int]) -> dict[int, str | None]:
        """The file each disk offset belongs to; None = no file (deleted data, the journal)."""
        blocks = {o: (o - self.start) // self.block for o in offsets}
        inode: dict[int, str] = {}
        wanted = " ".join(str(b) for b in sorted(set(blocks.values())))
        for line in self.run([f"icheck {wanted}"]).splitlines():
            m = re.fullmatch(r"(\d+)\t(\d+)", line)
            if m:
                inode[int(m[1])] = m[2]
        names: dict[str, str] = {}
        if inode:
            for line in self.run(["ncheck " + " ".join(sorted(set(inode.values())))]).splitlines():
                m = re.fullmatch(r"(\d+)\t(.+)", line)
                if m:
                    names.setdefault(m[1], re.sub("^/+", "/", m[2]))
        return {o: names.get(inode.get(b, "")) for o, b in blocks.items()}


class PackageFiles:
    """Checksums of what the packages on the image installed, on the disk and in container layers."""

    LAYERS = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"

    def __init__(self, root: Ext4) -> None:
        self.root = root
        self.md5: set[str] = set()
        bases = ["", *(f"{self.LAYERS}/{e.name}/fs" for e in root.ls(self.LAYERS) if e.is_dir)]
        lists = [
            f"<{e.inode}>"
            for base in bases
            for e in root.ls(f"{base}/var/lib/dpkg/info")
            if e.name.endswith(".md5sums")
        ]
        for data in root.read_many(lists).values():
            self.md5.update(line.split(None, 1)[0].decode() for line in data.splitlines() if line)
        self._pip: dict[str, set[str]] = {}

    def _pip_sums(self, site: str) -> set[str]:
        if site not in self._pip:
            sums: set[str] = set()
            records = [
                f"{site}/{e.name}/RECORD" for e in self.root.ls(site) if e.name.endswith(".dist-info")
            ]
            for data in self.root.read_many(records).values():
                sums.update(re.findall(r",sha256=([\w-]+),", data.decode(errors="replace")))
            self._pip[site] = sums
        return self._pip[site]

    def unchanged(self, fs: Ext4, path: str) -> bool:
        """True when the file is exactly what a package installed. Compiled Python counts by its
        source file."""
        m = re.fullmatch(r"(.*)/__pycache__/([^/]+)\.cpython-\d+(?:\.opt-\d)?\.pyc", path)
        if m:
            path = f"{m[1]}/{m[2]}.py"
        data = fs.read(path)
        if not data:
            return False
        if hashlib.md5(data).hexdigest() in self.md5:
            return True
        site = re.match(r".*?/(?:site|dist)-packages(?=/)", path)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        return site is not None and digest in self._pip_sums(site[0])


# ------------------------------------------------------------------ places that must be empty


def check_places(fs: Ext4) -> list[str]:
    bad: list[str] = []

    def none_in(path: str, what: str, allow: tuple[str, ...] = ()) -> None:
        bad.extend(f"{path}/{e.name}: {what}" for e in fs.ls(path) if e.name not in allow)

    none_in("/home", "a home folder is left")
    none_in("/var/lib/cloud", "cloud-init state is left (it can hold ssh keys)")
    none_in("/etc/sudoers.d", "a sudo rule is left", ("README",))
    none_in("/etc/netplan", "a network config is left")
    none_in("/var/lib/docker/containers", "a container is left")
    none_in("/var/lib/docker/volumes", "a volume is left", ("backingFsBlockDev", "metadata.db"))
    none_in("/var/lib/pyre", "lab state is left (runs, quarantine)")
    none_in("/opt/pyre", "unexpected file", ("wheels", "image-info"))
    bad += [f"/opt/pyre/wheels/{e.name}: PYRE's own code is on the image"
            for e in fs.ls("/opt/pyre/wheels") if e.name.startswith("pyre-")]  # fmt: skip
    bad += [f"/etc/ssh/{e.name}: an ssh host key"
            for e in fs.ls("/etc/ssh") if e.name.startswith("ssh_host_")]  # fmt: skip
    bad += [f"/root/.ssh/{e.name}: an ssh file of root" for e in fs.ls("/root/.ssh") if e.size]
    private = re.compile(
        r"\..*history|\.(lesshst|viminfo|netrc|git-credentials|gitconfig|npmrc|pypirc|aws|config"
        r"|azure|gnupg|kube|wget-hsts)"
    )
    bad += [f"/root/{e.name}: history or credentials of root"
            for e in fs.ls("/root") if private.fullmatch(e.name)]  # fmt: skip
    if any(e.name == "pyre-lab" for e in fs.ls("/etc")):
        bad.append("/etc/pyre-lab: the lab marker is left")
    if fs.read("/etc/machine-id").strip() not in (b"", b"uninitialized"):
        bad.append("/etc/machine-id: the machine id is set")
    passwd = fs.read("/etc/passwd").decode(errors="replace")
    if not passwd:
        raise CheckError("cannot read /etc/passwd: is this a lab image?")
    for name, _, uid, *_ in (line.split(":") for line in passwd.splitlines() if line.count(":") > 2):
        if int(uid) >= 1000 and name != "nobody":
            bad.append(f"/etc/passwd: a user account is left (uid {uid})")
    for line in fs.read("/etc/shadow").decode(errors="replace").splitlines():
        if line.count(":") > 1 and line.split(":")[1].startswith("$"):
            bad.append("/etc/shadow: a password hash is set")
    docker_cfg = fs.read("/root/.docker/config.json")
    if docker_cfg and re.search(rb'"(auths?|credsStore|credHelpers)"\s*:\s*[{"][^}"]', docker_cfg):
        bad.append("/root/.docker/config.json: a registry login")

    def logs(path: str, depth: int = 0) -> None:
        for e in fs.ls(path):
            if e.is_dir and depth < 4:
                logs(f"{path}/{e.name}", depth + 1)
            elif not e.is_dir and e.size and e.name not in ("README", "wtmp"):
                bad.append(f"{path}/{e.name}: a log that is not empty")

    logs("/var/log")
    return bad


def check_wheels(fs: Ext4, strings: dict[str, bytes], tmp: Path) -> list[str]:
    """Wheels are zip files, so the disk scan cannot see into them."""
    bad = []
    names = [f"/opt/pyre/wheels/{e.name}" for e in fs.ls("/opt/pyre/wheels") if e.size]
    for name, data in fs.read_many(names).items():
        local = tmp / "wheel.zip"
        local.write_bytes(data)
        try:
            with zipfile.ZipFile(local) as zf:
                for member in zf.namelist():
                    body = zf.read(member)
                    bad += [
                        f"{name} ({member}): {kind.split('#')[0]}"
                        for kind, text in strings.items()
                        if text in body
                    ]
        except zipfile.BadZipFile:
            bad.append(f"{name}: not a wheel")
    return bad


# ------------------------------------------------------------------ all of it


def check(image: Path, tmp: Path, strings: dict[str, bytes]) -> tuple[list[str], int]:
    """(problems, matches accepted because they are in unchanged package files)."""
    info = json.loads(_qemu("info", "--output=json", str(image)))
    problems = []
    if info.get("backing-filename"):
        problems.append("the image points to another disk file on the build machine")
    with image.open("rb") as f:
        head = f.read(1 << 20)  # the qcow2 header, before the compressed data
    problems += [f"image header: {kind}" for _, kind in find_all(head, strings)]

    raw = tmp / "disk.raw"
    _qemu("convert", "-O", "raw", str(image), str(raw))
    parts = [(start, end, Ext4(raw, start, tmp)) for start, end in partitions(raw)]
    linux = [(end - start, fs) for start, end, fs in parts if fs.ok]
    if not linux:
        raise CheckError("no ext4 filesystem on the image")
    root = max(linux, key=lambda p: p[0])[1]

    problems += check_places(root)
    problems += check_wheels(root, strings, tmp)

    packages: PackageFiles | None = None
    stock: dict[str, bool] = {}
    accepted = 0
    hits = scan(raw, strings)
    for start, end, fs in parts:
        inside = [h for h in hits if start <= h.offset < end]
        if not inside:
            continue
        if not fs.ok:
            problems += [f"a non-ext4 partition: {h.kind}" for h in inside]
            continue
        owners = fs.owners([h.offset for h in inside])
        for h in inside:
            path = owners[h.offset]
            if path is None:
                problems.append(f"deleted data or the filesystem journal: {h.kind}")
                continue
            if path not in stock:
                packages = packages or PackageFiles(root)
                stock[path] = packages.unchanged(fs, path)
            if stock[path]:
                accepted += 1
            else:
                problems.append(f"{path}: {h.kind}")
    outside = [h for h in hits if not any(s <= h.offset < e for s, e, _ in parts)]
    problems += [f"outside every partition: {h.kind}" for h in outside]
    return list(dict.fromkeys(problems)), accepted


def _qemu(*args: str) -> str:
    try:
        res = subprocess.run(["qemu-img", *args], capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise CheckError("qemu-img is missing (macOS: brew install qemu)") from exc
    if res.returncode != 0:
        raise CheckError(f"qemu-img {args[0]} failed: {res.stderr.strip()[-300:]}")
    return res.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a lab image for credentials and personal data")
    parser.add_argument("image", type=Path)
    image: Path = parser.parse_args(argv).image
    if not image.is_file():
        print(f"check_image: no such file: {image}", file=sys.stderr)
        return 2
    strings = machine_strings()
    print(f"checking {image.name}: {len(CREDENTIALS)} kinds of credentials, {len(strings)} strings "
          f"of this machine{'' if EXTRA_STRINGS.is_file() else f' (add your own in {EXTRA_STRINGS})'}")  # fmt: skip
    try:
        with tempfile.TemporaryDirectory(dir=image.parent, prefix=".image-check-") as tmp:
            problems, accepted = check(image, Path(tmp), strings)
    except CheckError as exc:
        print(f"NOT CHECKED: {exc}", file=sys.stderr)
        return 2
    print(f"{accepted} example keys and the like are in unchanged files of public packages")
    if problems:
        print(f"NOT CLEAN: {len(problems)} problem(s). Do not publish this image.")
        for p in problems[:50]:
            print(f"  - {p}")
        return 1
    print("CLEAN: no credentials and nothing of the build machine")
    return 0


if __name__ == "__main__":
    sys.exit(main())
