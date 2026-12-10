"""Controlled sample corpus for real CVEs: `corpus/<cve>/<sample>/`.

A sample is a PoC that PYRE ships itself, labeled with the verdict it must get. It uses the
testbed scenario format — `scenario.yaml` (title, args, expectation per variant) next to the
entry point — so the label lives beside the code and the same `testbed.compare` checks it.
Only the reference differs: `corpus:<cve>/<id>` instead of `testbed:<id>`.

Safety rules for every sample: it runs only where `/etc/pyre-lab` exists, touches only
PYRE canaries and honeytokens, and sends only to sinkholed TEST-NET-3 / `*.invalid` addresses.

Samples built on a third-party PoC whose licence does not allow redistribution live in
`corpus-local/<cve>/<sample>/` instead: same format, git-ignored, never published. Each keeps the
original file unchanged with its source, commit and SHA-256 in `SOURCE.md`.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from .context import normalize_cve
from .errors import InputError
from .testbed import TestbedScenario

REF_PREFIX = "corpus:"


def corpus_root() -> Path:
    """`corpus/` of this checkout (the lab uses an editable install), or $PYRE_CORPUS_DIR."""
    env = os.environ.get("PYRE_CORPUS_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "corpus"


def local_root() -> Path:
    """`corpus-local/` (git-ignored samples that must not be published), or $PYRE_CORPUS_LOCAL_DIR."""
    env = os.environ.get("PYRE_CORPUS_LOCAL_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "corpus-local"


class CorpusSample(TestbedScenario):
    """A labeled sample for one CVE; `expect` holds the verdict it must get."""

    cve_id: str = ""
    local: bool = False  # from corpus-local/: built on a third-party PoC, never published

    @property
    def ref(self) -> str:
        return f"{REF_PREFIX}{self.cve_id.lower()}/{self.id}"


def load_samples(cve_id: str, root: Path | None = None) -> list[CorpusSample]:
    """The CVE's samples from `corpus/` and `corpus-local/` (only `root` when it is given)."""
    cve = normalize_cve(cve_id)
    roots = [(root, False)] if root is not None else [(corpus_root(), False), (local_root(), True)]
    out: list[CorpusSample] = []
    for base, local in roots:
        d = base / cve.lower()
        if d.is_dir():
            out += [
                _load(x, cve, local) for x in sorted(d.iterdir()) if (x / "scenario.yaml").is_file()
            ]
    ids = [s.id for s in out]
    if dup := sorted({i for i in ids if ids.count(i) > 1}):
        raise InputError(f"{cve}: sample id in both corpus/ and corpus-local/: {', '.join(dup)}")
    return sorted(out, key=lambda s: s.id)


def get_sample(cve_id: str, sample_id: str, root: Path | None = None) -> CorpusSample:
    samples = load_samples(cve_id, root)
    for s in samples:
        if s.id == sample_id:
            return s
    known = ", ".join(s.id for s in samples) or "none"
    raise InputError(f"unknown sample for {cve_id}: {sample_id!r} (known: {known})")


def _load(d: Path, cve_id: str, local: bool = False) -> CorpusSample:
    data = yaml.safe_load((d / "scenario.yaml").read_text(encoding="utf-8")) or {}
    sample = CorpusSample.model_validate({**data, "cve_id": cve_id, "local": local})
    if sample.id != d.name:
        raise InputError(f"{d}: id {sample.id!r} must equal the directory name")
    if not (d / sample.entrypoint).is_file():
        raise InputError(f"{d}: entrypoint {sample.entrypoint!r} not found")
    sample._dir = d
    return sample
