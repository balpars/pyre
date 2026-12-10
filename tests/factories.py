"""Test helpers: Observation with default context, and event shortcuts."""

from __future__ import annotations

from typing import Any

from pyre.artifacts import Event, EventKind, Observation, Role, SensorCheck, Target

TARGET_IP = "10.88.0.2"
RESEARCHER_IP = "10.88.0.3"
CANARY = "PYRE-CAN-aaaa"
HONEY_SSH = "PYRE-HT-ssh1"
SSH_KEY = "/home/alice/.ssh/id_rsa"
AWS_CREDS = "/home/alice/.aws/credentials"


def make_observation(**overrides: Any) -> Observation:
    base: dict[str, Any] = {
        "run_id": "test-run",
        "cve_id": "cve-test",
        "poc_ref": "poc/test",
        "target_hosts": [TARGET_IP],
        "researcher_host": RESEARCHER_IP,
        "service_binaries": ["httpd", "java"],
        "listeners": [1389],
        "canaries": {"/etc/passwd": CANARY},
        "honeytokens": {"ssh": HONEY_SSH},
        "honeytoken_paths": [SSH_KEY, AWS_CREDS],
        "sensor_check": SensorCheck(researcher_ok=True, target_ok=True),
    }
    base.update(overrides)
    return Observation(**base)


def verified_target() -> Target:
    return Target(cve_id="cve-test", verified_vulnerable=True, verify_method="reference-poc")


def ev(role: Role, kind: EventKind, **fields: Any) -> Event:
    return Event(role=role, kind=kind, **fields)


def t_exec(binary: str, *args: str, ancestors: list[str] | None = None, **kw: Any) -> Event:
    return ev(
        Role.TARGET,
        EventKind.EXEC,
        binary=binary,
        args=list(args),
        ancestors=ancestors if ancestors is not None else ["/usr/local/apache2/bin/httpd"],
        **kw,
    )


def r_exec(binary: str, *args: str, **kw: Any) -> Event:
    return ev(Role.RESEARCHER, EventKind.EXEC, binary=binary, args=list(args), **kw)
