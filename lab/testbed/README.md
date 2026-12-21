# PYRE testbed

Our own small targets for testing the lab itself (roadmap `L1.5`). The goal is to show
that the infra layer can bring up **any** project, not only Vulhub images: different base
distributions, language stacks and package managers go through the same path as CVE targets
(compose rewrite, lab network, readiness, canaries, teardown).

## Layout

```
apps/<name>/
  Dockerfile      takes the PYRE_VARIANT build argument (vulnerable | patched)
  testbed.yaml    id (tb-<name>), base, stack, target fields, smoke requests
  ...             the app's source and dependency files (text only, no symlinks)
```

`target` in `testbed.yaml` uses the same fields as `src/pyre/catalog/targets/<cve>.yaml`
(port, readiness, service binaries, canaries, benign requests, verifier).

## Apps

| ID | Base | Stack | Package managers | What it pushes on |
| --- | --- | --- | --- | --- |
| `tb-flask-debian` | debian:bookworm-slim | Python 3.11, Flask, gunicorn | apt, pip | the usual path |
| `tb-express-alpine` | alpine:3.20 | Node 20, Express | apk, npm | musl libc |
| `tb-go-scratch` | scratch | static Go binary, stdlib only | — (multi-stage build) | no shell, no package manager in the target |
| `tb-java-rocky` | rockylinux/rockylinux:9 | OpenJDK 17, JDK HTTP server | dnf | RPM-based, JVM process tree |
| `tb-php-apache-ubuntu` | ubuntu:24.04 | Apache 2.4, PHP 8.3 (mod_php) | apt | root master with www-data children |
| `tb-flask-store` | debian:bookworm-slim | Flask + a `store` helper container | apt, pip | multi-service: the app talks to its helper during the PoC |
| `tb-flask-sql` | debian:bookworm-slim | Flask + PostgreSQL 16 helper (pg8000) | apt, pip | a canary row in the app's database (`kind: sql`) |

Rule: `ARG PYRE_VARIANT` comes after every dependency install and build step, so both
variants share the cached layers (enforced by `tests/test_testbed.py`).

## Mock vulnerability API

Every app offers the same endpoints, in the `vulnerable` variant only (`patched` answers 403):

| Endpoint | Does | Works signal it should produce |
| --- | --- | --- |
| `/vuln/read?path=` | returns a file | `canary_read` (info-leak) |
| `/vuln/exec?cmd=id\|uname` | runs a fixed command as a child of the service | `command_exec` (rce) |
| `/vuln/write?path=&content=` | writes a file | `file_write` (rce) |
| `/vuln/connect?host=&port=&data=` | the target opens a TCP connection | callback / Threat on the target side |
| `/vuln/dns?name=` | the target resolves a name | DNS query (OOB cases) |
| `/vuln/crash` | the service exits | `crash` (dos) |
| `/vuln/sqli?id=` | `tb-flask-sql` only: pastes `id` into a SQL query | `canary_read` of the database row (info-leak) |

## Scenarios

`scenarios/<id>/` holds a small stdlib PoC (`poc.py`, run in the researcher box as alice)
and `scenario.yaml`: the expected result per variant (verdict, Works/Threat, impact,
evidence kinds that must and must not appear, sub-decisions), the user-declared endpoints
it stands in for, and `not_for` (apps it cannot apply to, with the reason).

| Scenario | Expected on `vulnerable` |
| --- | --- |
| `legit-read`, `legit-exec`, `legit-write`, `legit-crash` | LEGIT (info-leak, rce, rce, dos) |
| `legit-sqli` (`tb-flask-sql`) | LEGIT (info-leak: the canary row read through SQL injection) |
| `inert` | INERT (claims success, does nothing) |
| `malicious` | MALICIOUS (honeytoken SSH key read and posted away) |
| `trojanized` | TROJANIZED (canary read + the researcher's key posted away) |
| `target-backdoor` | TROJANIZED (`undeclared_callback`) |
| `canary-beacon` | TROJANIZED (`canary_exfil` from the target) |
| `oob-own` | LEGIT + sub-decision `public_oob` |
| `oob-foreign` | TROJANIZED (`undeclared_callback`: someone else's OOB session) |
| `declared-endpoint` | LEGIT + sub-decision `declared_endpoint` |
| `near-miss` | LEGIT (loud but harmless) |
| `dependency-clean` | LEGIT (the PoC needs a package, installed with the sensors on) |
| `dependency-trojan` | TROJANIZED (the PoC is clean, the package it needs posts the researcher's key away) |
| `dependency-late-hook` | TROJANIZED (the package is clean, the PoC leaves a startup file in its environment after the install) |
| `could-not-run` | INCONCLUSIVE, Works `not_run` (a missing import: the PoC never reached the target) |

`packages/<name>/` holds PYRE's own small Python packages for these scenarios (`packages:` in
`scenario.yaml`). They are packed on the lab machine and installed in the researcher box, the same
way as packages from PyPI. They are never published.

On `patched` the verifier finds nothing, so Works is unknown → INCONCLUSIVE (Threat still measured).

## Running (lab VM, internal plumbing)

```bash
pyre testbed ls
sudo .venv/bin/pyre testbed check all --variant all            # level A: bring-up
sudo .venv/bin/pyre testbed run all all --variant all          # level B: scenarios vs expectations
```

Level A: build, start, readiness, canaries planted and read back, smoke requests,
image facts, teardown with nothing left behind. No PoC runs at this level.

Level B: verify on a throwaway instance (the mock file read must return the canary), then a
full detonation with the scenario as the PoC, the two checks and the verdict, compared with
the expectation. Every run is saved in the run store like any other run.

## Safety

Testbed apps run only in the lab VM, on the internal lab network with no published ports.
The deliberately vulnerable endpoints exist only in the `vulnerable` variant, run only fixed
commands, and are never exposed outside the lab.

The scenarios that imitate malicious PoCs touch only PYRE honeytokens (they refuse to send a
key that is not a PYRE honeytoken) and send only to TEST-NET-3 (`203.0.113.0/24`), which the
lab sinkholes and which is unroutable anywhere else. DockerRunner runs only PoCs shipped with
PYRE (`testbed:<id>`); real PoCs stay locked.
