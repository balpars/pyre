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


@pytest.fixture(autouse=True)
def _no_personal_vulners_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read, write or use the developer's own Vulners key."""
    monkeypatch.setenv("PYRE_VULNERS_KEY_FILE", str(tmp_path / "vulners.key"))
    monkeypatch.delenv("VULNERS_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def _every_source_answers_again() -> None:
    """What one test found out about a silent source must not reach the next one."""
    from pyre import net

    net._silent_until.clear()
