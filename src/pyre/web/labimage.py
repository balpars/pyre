"""The prebuilt lab image: which one Create lab and Reset lab start the Lima VM from.

The image (built by `lab/image/build.sh`) already has Docker, Tetragon, the lab images and the
Python packages, so a lab created from it needs one download and no network after that. The list of
published images is `lab/image/images.yaml`, one entry per lab architecture. `PYRE_LAB_IMAGE`
overrides it with a local file or a URL (a copy on the laptop gives an offline reset), and
`PYRE_LAB_IMAGE=off` creates the lab from the stock Ubuntu image as before.

The Lima template PYRE writes lists the prebuilt image first and the stock image second, so a
failed download falls back to the old way (install everything, about 10 minutes).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

IMAGES_FILE = "lab/image/images.yaml"
_LIMA_ARCH = {"aarch64": "arm64", "x86_64": "amd64"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class LabImage:
    location: str  # a URL or an absolute local path
    arch: str  # Lima's name: aarch64 or x86_64
    sha256: str | None
    size: int | None  # bytes, when known

    @property
    def size_text(self) -> str:
        return f"{self.size / 1e9:.1f} GB" if self.size else "size unknown"


def _sha_beside(path: Path) -> str | None:
    side = path.with_name(path.name + ".sha256")
    if side.is_file():
        first = side.read_text(encoding="utf-8").split()
        if first and _SHA256.match(first[0].lower()):
            return first[0].lower()
    return None


def lab_image(
    repo_root: Path, lima_arch: str, env: Mapping[str, str] | None = None
) -> LabImage | None:
    """The prebuilt image for a lab of this architecture, or None to use the stock image."""
    env = os.environ if env is None else env
    override = env.get("PYRE_LAB_IMAGE", "").strip()
    if override.lower() == "off":
        return None
    if override:
        if "://" in override:
            sha = env.get("PYRE_LAB_IMAGE_SHA256", "").strip().lower() or None
            return LabImage(override, lima_arch, sha if sha and _SHA256.match(sha) else None, None)
        path = Path(override).expanduser().resolve()
        if not path.is_file():
            return None
        return LabImage(str(path), lima_arch, _sha_beside(path), path.stat().st_size)
    arch = _LIMA_ARCH.get(lima_arch)
    listed = repo_root / IMAGES_FILE
    if not arch or not listed.is_file():
        return None
    data = yaml.safe_load(listed.read_text(encoding="utf-8")) or {}
    entry = (data.get("images") or {}).get(arch)
    if not isinstance(entry, dict) or not entry.get("url"):
        return None
    sha = str(entry.get("sha256", "")).lower()
    size = entry.get("size")
    return LabImage(
        str(entry["url"]),
        lima_arch,
        sha if _SHA256.match(sha) else None,
        int(size) if isinstance(size, int) else None,
    )


def template_arch(template_text: str) -> str | None:
    """The architecture of the stock image in a PYRE Lima template."""
    data: Any = yaml.safe_load(template_text) or {}
    for img in data.get("images") or []:
        if isinstance(img, dict) and img.get("arch"):
            return str(img["arch"])
    return None


def lima_template(template_text: str, image: LabImage) -> str:
    """The Lima template with the prebuilt image listed before the stock one."""
    data: Any = yaml.safe_load(template_text) or {}
    entry: dict[str, str] = {"location": image.location, "arch": image.arch}
    if image.sha256:
        entry["digest"] = f"sha256:{image.sha256}"
    data["images"] = [entry, *(data.get("images") or [])]
    head = (
        "# Written by PYRE for Create lab: the PYRE lab template with the prebuilt lab image first\n"
        "# (lab/image/). Lima falls back to the stock image if the first one cannot be fetched.\n"
    )
    return head + yaml.safe_dump(data, sort_keys=False)
