"""Which prebuilt lab image Create lab uses, and the Lima template written for it."""

from __future__ import annotations

from pathlib import Path

import yaml

from pyre.web.labimage import lab_image, lima_template, template_arch

SHA = "b" * 64
STOCK = "images:\n  - location: https://cloud-images.example/arm64.img\n    arch: aarch64\nmounts: []\n"


def _listed(root: Path, body: str) -> None:
    (root / "lab/image").mkdir(parents=True)
    (root / "lab/image/images.yaml").write_text(body)


def test_no_list_or_no_entry_means_the_stock_image(tmp_path: Path) -> None:
    assert lab_image(tmp_path, "aarch64", {}) is None
    _listed(tmp_path, "images: {}\n")
    assert lab_image(tmp_path, "aarch64", {}) is None


def test_entry_for_this_architecture(tmp_path: Path) -> None:
    _listed(
        tmp_path,
        f"images:\n  arm64:\n    url: https://example.test/a.qcow2\n    sha256: {SHA}\n    size: 2400000000\n",
    )
    img = lab_image(tmp_path, "aarch64", {})
    assert img and img.location == "https://example.test/a.qcow2" and img.sha256 == SHA
    assert img.size_text == "2.4 GB"
    assert lab_image(tmp_path, "x86_64", {}) is None  # no amd64 entry
    assert lab_image(tmp_path, "aarch64", {"PYRE_LAB_IMAGE": "off"}) is None


def test_local_copy_overrides_the_list(tmp_path: Path) -> None:
    """A copy on the laptop: Create and Reset lab work with no network."""
    disk = tmp_path / "pyre-lab-arm64.qcow2"
    disk.write_bytes(b"QFI\xfb" + b"\0" * 60)
    (tmp_path / "pyre-lab-arm64.qcow2.sha256").write_text(f"{SHA}  pyre-lab-arm64.qcow2\n")
    img = lab_image(tmp_path, "aarch64", {"PYRE_LAB_IMAGE": str(disk)})
    assert img and img.location == str(disk.resolve()) and img.sha256 == SHA and img.size == 64
    assert lab_image(tmp_path, "aarch64", {"PYRE_LAB_IMAGE": str(tmp_path / "missing")}) is None
    url = lab_image(tmp_path, "aarch64", {"PYRE_LAB_IMAGE": "https://mirror.test/x.qcow2"})
    assert url and url.sha256 is None


def test_template_lists_the_image_before_the_stock_one(tmp_path: Path) -> None:
    _listed(tmp_path, f"images:\n  arm64:\n    url: https://example.test/a.qcow2\n    sha256: {SHA}\n")
    assert template_arch(STOCK) == "aarch64"
    img = lab_image(tmp_path, "aarch64", {})
    assert img
    data = yaml.safe_load(lima_template(STOCK, img))
    assert [i["location"] for i in data["images"]] == [
        "https://example.test/a.qcow2",
        "https://cloud-images.example/arm64.img",
    ]
    assert data["images"][0]["digest"] == f"sha256:{SHA}" and data["mounts"] == []


def test_repo_list_parses() -> None:
    root = Path(__file__).resolve().parents[1]
    data = yaml.safe_load((root / "lab/image/images.yaml").read_text())
    assert isinstance(data.get("images"), dict)
