"""CTF lab, the pure part: a challenge from a working PoC (design: "CTF / Lab Factory").

The verified target is the challenge; the clean check is the intended solution. Nothing comes from
the PoC's code: a run whose Works is HIT gives a clean check (rebuilt from the request that reached
the target, validated in the lab), and the challenge reuses exactly that:

- the machine: the vulnerable variant of the run's target, with a random flag where the check
  reads its file;
- the solve: the check's request(s) with the flag's path, plus a flag pattern;
- the writeup: what the request does, and the lab proof (vulnerable gives the flag, patched not).

`lab/ctf_run.py` stages the package, proves the solve on the vulnerable and patched targets, and
starts and stops machines for players. The web manages them (`/ctf`).

A challenge is a deliberately vulnerable service: run it only on an isolated machine, published
on 127.0.0.1 (the default here).
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .clean_check import CANARY_VAR, CleanCheck, HttpRequest, _raw
from .errors import PyreError

CTF_DIR = "ctf"
CHALLENGE_FILE = "challenge.json"
FLAG_RE = r"PYRE\{[0-9a-f]{32}\}"
DEFAULT_FLAG_PATH = "/flag.txt"
DEFAULT_PORT = 8080
_ID_RE = re.compile(r"^cve-\d{4}-\d{4,7}-[0-9a-f]{6}$")
_FLAG_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,120}$")


class CtfError(PyreError):
    """No challenge can be built or run (the reason is the message)."""


class SolveRun(BaseModel):
    """The solve against one variant of the target, in the lab."""

    variant: str
    flag_found: bool | None  # None: the machine did not come up or the solve did not run
    detail: str = ""
    seconds: float = 0.0


class Challenge(BaseModel):
    id: str
    cve_id: str
    title: str
    description: str
    hints: list[str] = Field(default_factory=list)
    category: str = "web"
    difficulty: str = "easy"
    service: str
    image: str  # the vulnerable image
    patched_image: str | None = None
    port: int  # the service port inside the container
    flag: str
    flag_path: str
    solve_requests: list[HttpRequest]
    source_run: str
    source_verdict: str
    check_id: str
    created_at: datetime
    validation: list[SolveRun] = Field(default_factory=list)

    @property
    def validated(self) -> bool:
        """The solve gets the flag on the vulnerable target and not on the patched one."""
        by = {r.variant: r for r in self.validation}
        vuln, patched = by.get("vulnerable"), by.get("patched")
        if vuln is None or vuln.flag_found is not True:
            return False
        return patched is None or patched.flag_found is False

    def check_flag(self, attempt: str) -> bool:
        return secrets.compare_digest(attempt.strip().encode(), self.flag.encode())


def check_id(value: str) -> str:
    if not _ID_RE.fullmatch(value):
        raise CtfError(f"invalid challenge id: {value[:40]!r}")
    return value


def new_flag() -> str:
    return "PYRE{" + secrets.token_hex(16) + "}"


def new_challenge_id(cve_id: str) -> str:
    return f"{cve_id.lower()}-{secrets.token_hex(3)}"


def solve_requests(check: CleanCheck, flag_path: str) -> list[HttpRequest]:
    """The check's requests reading `flag_path` instead of the lab canary."""
    if CANARY_VAR not in check.variables:
        raise CtfError(
            "this clean check does not read a file on the target, so there is no place for a flag "
            "(the CTF lab supports file-read checks for now)"
        )
    values = {**check.variables, CANARY_VAR: flag_path}
    return [r.with_values(values) for r in check.requests]


def make_challenge(
    check: CleanCheck,
    *,
    service: str,
    image: str,
    patched_image: str | None,
    port: int,
    flag_path: str = DEFAULT_FLAG_PATH,
    now: datetime | None = None,
) -> Challenge:
    if not check.validated:
        raise CtfError("the clean check is not validated in the lab, build a validated one first")
    if not _FLAG_PATH_RE.fullmatch(flag_path) or ".." in flag_path:
        raise CtfError(f"invalid flag path: {flag_path!r}")
    impact = (check.impact or "exploit").replace("-", " ")
    return Challenge(
        id=new_challenge_id(check.cve_id),
        cve_id=check.cve_id,
        title=f"{service.capitalize()} {impact}",
        description=(
            f"An old {service.capitalize()} server is running. The flag is in {flag_path} on that machine, "
            "outside anything the server means to show you. Read it. Flag format: PYRE{…}."
        ),
        hints=[
            "Find out exactly which software and version the server runs.",
            f"That version has a known {impact} bug.",
            f"It is {check.cve_id}.",
        ],
        service=service,
        image=image,
        patched_image=patched_image,
        port=port,
        flag=new_flag(),
        flag_path=flag_path,
        solve_requests=solve_requests(check, flag_path),
        source_run=check.source_run,
        source_verdict=check.source_verdict,
        check_id=check.check_id(),
        created_at=now or datetime.now(UTC),
    )


# ---------- the package ----------


def package_compose(
    service_name: str, service: dict[str, Any], *, challenge: Challenge, build_dir: str | None
) -> str:
    """The challenge's compose file: the target service, the flag mounted read-only, the port on
    127.0.0.1 only (`PYRE_CTF_PORT`, default 8080). Lab-only settings (networks, labels) dropped."""
    svc = {k: v for k, v in service.items() if k not in ("networks", "labels", "container_name")}
    if build_dir is not None and "build" in svc:
        build = svc["build"]
        if isinstance(build, str):
            svc["build"] = build_dir
        else:
            svc["build"] = {**build, "context": build_dir}
    svc["ports"] = [f"127.0.0.1:${{PYRE_CTF_PORT:-{DEFAULT_PORT}}}:{challenge.port}"]
    svc["volumes"] = [*svc.get("volumes", []), f"./flag.txt:{challenge.flag_path}:ro"]
    svc["labels"] = {"pyre.ctf": challenge.id}
    svc["restart"] = "no"
    doc = {"services": {service_name: svc}}
    head = (
        f"# PYRE CTF challenge {challenge.id} ({challenge.cve_id}): a deliberately vulnerable "
        "service.\n# Run it only on an isolated machine. The port is published on 127.0.0.1.\n"
    )
    return head + yaml.safe_dump(doc, sort_keys=False)


def solve_script(challenge: Challenge) -> str:
    reqs = json.dumps([r.model_dump(mode="json") for r in challenge.solve_requests])
    return f'''#!/usr/bin/env python3
"""Solve for the PYRE challenge {challenge.id} ({challenge.cve_id}).

Usage: python3 solve.py [host] [port]      (default: 127.0.0.1 {DEFAULT_PORT})

Sends the request(s) PYRE proved in the lab, byte for byte, and prints the flag.
Standard library only. It talks only to the host and port it is given.
"""

import json
import re
import socket
import sys

REQUESTS = json.loads({reqs!r})
FLAG = re.compile(rb"{FLAG_RE}")


def raw(req, host):
    body = req.get("body", "").encode()
    lines = [f"{{req['method']}} {{req['target']}} HTTP/1.1", f"Host: {{host}}"]
    lines += [f"{{k}}: {{v}}" for k, v in req.get("headers", [])]
    if body:
        lines.append(f"Content-Length: {{len(body)}}")
    lines.append("Connection: close")
    return ("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode() + body


def send(host, port, req):
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(raw(req, host))
        data = b""
        while len(data) < 1_000_000:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    return data


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else {DEFAULT_PORT}
    for req in REQUESTS:
        found = FLAG.search(send(host, port, req))
        if found:
            print(found.group().decode())
            return 0
    print("no flag in the response", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
'''


def writeup(challenge: Challenge, check: CleanCheck) -> str:
    reqs = "\n\n".join(_raw(r, "<host>:<port>").rstrip() for r in challenge.solve_requests)
    proof = {v.variant: v for v in challenge.validation}
    rows = []
    for variant, image in (
        ("vulnerable", challenge.image),
        ("patched", challenge.patched_image),
    ):
        run = proof.get(variant)
        if image is None:
            continue
        got = (
            "not run"
            if run is None or run.flag_found is None
            else ("flag" if run.flag_found else "no flag")
        )
        rows.append(f"| {variant} | `{image}` | {got} |")
    lab = "\n".join(
        f"| {v.variant} | {v.works} | {v.threat} | status {v.status} |" for v in check.validation
    )
    return f"""# {challenge.title}: solution

**Challenge** `{challenge.id}` · **CVE** [{challenge.cve_id}](https://nvd.nist.gov/vuln/detail/{challenge.cve_id}) · {challenge.category} · {challenge.difficulty}

## The machine

The server runs {challenge.service} (`{challenge.image}`) on port {challenge.port}. The flag is in
`{challenge.flag_path}` on the server, outside what it is configured to serve.

## Solution

1. Fingerprint the server: the response headers give the software and version.
2. That version has {challenge.cve_id}. One request is enough:

```http
{reqs}
```

3. The response carries the flag. `solve/solve.py <host> <port>` sends exactly this request.

## Why it works, and the proof

PYRE ran the solve in the lab against the vulnerable build and against the fixed one:

| Target | Image | Solve |
| --- | --- | --- |
{chr(10).join(rows)}

The request itself was proven earlier, from target-side telemetry, when PYRE built the clean check
`{challenge.check_id}`:

| Variant | Works | Threat | Response |
| --- | --- | --- | --- |
{lab}

## The fix

Upgrade to the fixed version{f" (`{challenge.patched_image}`)" if challenge.patched_image else ""}.

## Where this challenge comes from

PYRE built it from lab run `{challenge.source_run}` ({challenge.source_verdict}). Nothing comes from
that PoC's code: the solve is the clean check PYRE rebuilt from the request that reached the
target, validated in the lab. PYRE proves that the intended path works. It cannot prove that no
other path exists.
"""


def readme(challenge: Challenge) -> str:
    return f"""# {challenge.title} ({challenge.id})

A PYRE CTF challenge for {challenge.cve_id}. **This is a deliberately vulnerable service.** Run it
only on an isolated machine. Its port is published on 127.0.0.1.

## For players

{challenge.description}

## For organizers

```sh
docker compose up -d --build                     # http://127.0.0.1:{DEFAULT_PORT}/
PYRE_CTF_PORT=9001 docker compose up -d --build   # another port
python3 solve/solve.py 127.0.0.1 {DEFAULT_PORT}   # prints the flag
docker compose down
```

- `challenge.yaml`: title, description, hints, flag (keep it out of the players' copy)
- `flag.txt`: mounted read-only at `{challenge.flag_path}`
- `solve/`: the solve script and the writeup. Change the flag by editing `flag.txt` and
  `challenge.yaml`. The solve finds any flag of the form `PYRE{{…}}`.
"""


def challenge_yaml(challenge: Challenge) -> str:
    doc = {
        "id": challenge.id,
        "title": challenge.title,
        "category": challenge.category,
        "difficulty": challenge.difficulty,
        "description": challenge.description,
        "hints": challenge.hints,
        "flag": challenge.flag,
        "flag_path": challenge.flag_path,
        "port": challenge.port,
        "cve": challenge.cve_id,
        "source": f"PYRE run {challenge.source_run}, clean check {challenge.check_id}",
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
