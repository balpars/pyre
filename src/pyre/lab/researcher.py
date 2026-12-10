"""Researcher box: the machine that runs the PoC, equipped with honeytokens.

Order matters: the box is first CREATED, the honeytokens are planted with `docker cp -a`
owned by alice, then the box is STARTED. So the box never runs without the secrets in
place, and the secrets' timestamps are older than the box's start.

Hardening via LabNetwork.run(harden=True): cap-drop ALL, no-new-privileges,
pids limit; plus a memory/CPU limit. No docker.sock, no host mounts.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from .honeytokens import HoneytokenSet
from .network import LabError, LabNetwork, _must

RESEARCHER_IMAGE = "pyre/researcher:dev"
ALICE_UID = 1000
HOSTNAME = "dev-laptop"


def stage_honeytokens(hs: HoneytokenSet, staging: Path, *, uid: int = ALICE_UID) -> None:
    """Write the honeytoken files to disk in the box's root layout (owned by alice)."""
    import os

    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    for abspath, content in hs.files.items():
        rel = abspath.lstrip("/")
        dest = staging / rel
        if not dest.resolve().is_relative_to(staging.resolve()):
            raise LabError(f"invalid honeytoken path: {abspath}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        dest.chmod(0o600 if "/.ssh/" in abspath or "credentials" in abspath else 0o644)
    # Everything under /home/alice must belong to alice (like a real home directory).
    home = staging / "home" / "alice"
    for p in [home, *home.rglob("*")]:
        if p.is_dir():
            p.chmod(0o700 if p.name in (".ssh", ".aws") else 0o755)
        try:
            os.chown(p, uid, uid)
        except PermissionError:
            pass  # ownership cannot be changed when not root (tests)


def start(
    net: LabNetwork,
    hs: HoneytokenSet,
    *,
    staging: Path,
    name: str = "researcher",
    extra: list[str] | None = None,
    image: str = RESEARCHER_IMAGE,
) -> str:
    stage_honeytokens(hs, staging)
    env_args: list[str] = []
    for k, v in hs.env.items():
        env_args += ["-e", f"{k}={v}"]
    cid = net.run(
        image,
        ["sleep", "infinity"],
        name=name,
        harden=True,
        start=False,
        extra=[
            "--platform",
            "linux/amd64",
            "--hostname",
            HOSTNAME,
            "--memory",
            "2g",
            "--cpus",
            "2",
            *env_args,
            *(extra or []),
        ],
    )
    _must(net.shell.run(["docker", "cp", "-a", f"{staging}/.", f"{cid}:/"]), "honeytoken planting")
    net.start(cid)
    return cid
