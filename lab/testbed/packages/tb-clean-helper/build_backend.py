"""Builds the package when pip installs it. Does nothing else."""

import zipfile
from pathlib import Path


def _wheel(directory, name, module):
    """A minimal wheel by hand, so that building needs no other package."""
    info = f"{name}-1.0.dist-info"
    members = {
        f"{name}.py": module,
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    members[f"{info}/RECORD"] = "".join(f"{m},,\n" for m in [*members, f"{info}/RECORD"])
    filename = f"{name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(Path(directory) / filename, "w") as zf:
        for member, text in members.items():
            zf.writestr(member, text)
    return filename


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return _wheel(wheel_directory, "tb_clean_helper", Path("tb_clean_helper.py").read_text())
