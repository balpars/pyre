"""Test-wide isolation from the developer's own machine setup."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _no_personal_llm_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read ~/.config/pyre/judges.yaml or the LLM env: a test must not call a real model."""
    monkeypatch.setenv("PYRE_JUDGES", str(tmp_path / "no-judges.yaml"))
    for var in ("PYRE_LLM_CONSENT", "PYRE_LLM_RECORDINGS"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture(autouse=True)
def _no_personal_lab_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read or write ~/.config/pyre/lab.yaml: tests talk to a fake lab only."""
    monkeypatch.setenv("PYRE_LAB_CONFIG", str(tmp_path / "lab.yaml"))
