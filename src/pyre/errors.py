"""PYRE's known error types. The CLI turns them into a readable message + exit code 2."""

from __future__ import annotations


class PyreError(Exception):
    """A known error shown to the user without a traceback."""


class FixtureNotFoundError(PyreError, FileNotFoundError):
    """No fixture for the requested CVE in mock mode."""


class NotReadyError(PyreError):
    """A not-yet-implemented live component (poc_collector/target synth/sandbox) was requested."""


class RunStoreError(PyreError):
    """The run store could not be read: unknown run_id, corrupt or old-schema file."""


class InputError(PyreError, ValueError):
    """Invalid user input (e.g. CVE id format)."""
