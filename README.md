# PYRE

Measures an exploit PoC on two independent axes in **a single detonation** and produces a four-corner verdict from the 2×2:

|                | Threat − | Threat + |
| -------------- | -------- | -------- |
| **Works +**    | `LEGIT`  | `TROJANIZED` ⚠️ |
| **Works −**    | `INERT`  | `MALICIOUS` |

- **Works** — did the exploit really hit the target?
- **Threat** — did the PoC hit whoever runs it (the researcher's machine)?

The most dangerous corner is `TROJANIZED`: a PoC that works but backdoors — it passes the naive "does it work?" test.

**Clean PoC export.** PYRE does not stop at the warning. When a PoC works — even a trojanized one — PYRE rebuilds a clean check from the request it saw reach the target (never from the PoC's code), validates it in the lab (hits the vulnerable target, misses the patched and mitigated ones, Threat SAFE) and exports it as a **nuclei template, a Metasploit auxiliary scanner module and an OpenVAS (NASL) check**, ready to adapt for a legitimate vulnerability assessment.

Full design: [`docs/DESIGN.md`](docs/DESIGN.md).

## Status

Phase 1 covers containerizable web CVEs. Live detonation (Docker + Tetragon + a sinkholed network) runs in a lab: a Linux x86_64 host, or a Lima VM on an Apple Silicon Mac. Before any PoC is judged, PYRE proves the target is vulnerable with its own verifier request (vulnerable HIT, patched MISS), so a "does not work" is never ambiguous.

All four corners are proven live with PYRE's own labeled samples (`corpus/`) on:

| CVE | What | Proof on the target |
| --- | --- | --- |
| CVE-2021-41773 | Apache httpd 2.4.49 path traversal | canary read |
| CVE-2025-55182 | React2Shell (React Server Components RCE) | command execution |
| CVE-2026-85706 | GitLab unauthenticated file read | canary read |
| CVE-2021-22205 | GitLab ExifTool DjVu RCE | command execution |

Samples only ever touch PYRE's canaries and honeytokens, and send only to sinkholed TEST-NET-3 addresses. Your own PoC can be uploaded on the CVE page (files or a zip) and runs only in the lab's researcher box; PYRE fetching PoCs from GitHub itself is disabled by default (`PYRE_ALLOW_POC_FETCH`).

Around the verdict: a version sweep (attack every release around the advisory's range to find builds it missed), a mitigation stress test (vary the verifier's request against your own configuration), a setup check (is this configuration exploitable?), a CTF lab built from a verified target, and an optional LLM judge panel that adds notes beside the verdict but never changes it.

## Setup

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev,web]"
pyre-web                           # http://127.0.0.1:8765 — the main interface
```

The lab: `lab/lima/pyre-lab-mac.yaml` (Lima on an Apple Silicon Mac) or, on a Linux host, `sudo bash lab/bootstrap.sh "$PWD"`; then `sudo .venv/bin/pyre doctor`. The web UI's Lab page walks through it.

## Usage

The web UI is the main interface: CVE → context and target plan → PoCs → live detonation → verdict → clean check. The CLI is the plumbing behind it.

```bash
pyre run cve-2021-44228 --mock     # TROJANIZED (working log4shell + SSH key read on the researcher box + beacon)
pyre run cve-2014-3120 --mock      # LEGIT (clean ES RCE)
pyre run cve-2099-00000 --mock     # INERT (the PoC says "VULNERABLE!", nothing happens on the target)
pyre run cve-2023-99991 --mock     # MALICIOUS (does not touch the target, dropper on the researcher box)
pyre run cve-2020-00002 --mock     # INCONCLUSIVE but Threat+ (the danger is not hidden)
pyre run cve-2021-44228 --mock --json   # machine-readable RunRecord
sudo pyre run CVE-2021-41773 --sample legit   # live, in the lab: verify the target, then detonate a corpus sample
sudo pyre run CVE-2021-41773 --poc ./my-poc --poc-command 'python3 exploit.py {TARGET_URL}'   # your own PoC, in the lab
sudo pyre lab-check                # in the lab: re-run everything proven (lab/check/suite.yaml)
pyre runs                          # saved runs (./runs or $PYRE_RUNS_DIR)
pyre show <run-id>                 # saved verdict
pyre replay <run-id>               # re-judge a saved observation with the current checks
pytest -q
```

Every run is saved under `runs/<run-id>/`: `run.json` (summary + the PoC's claim), `observation.json` (raw telemetry), `verdict.json`, `events.jsonl` (lifecycle).

## Architecture (Phase 1)

```
PoC Collector → Target Builder → Detonation → Exploit + Threat checks → Verdict
                                  (target + researcher box)  (Works · Threat)    │
                                                                  Works + ────────┘
                                                                     ↓
                                            Clean check (from the capture) → lab-validated → nuclei / Metasploit / OpenVAS
```

See `docs/DESIGN.md` for details and the full two-ended (triage + CTF) architecture.

## License

MIT (for research). For the dual-use warning and ethical limits, see `docs/DESIGN.md` → "Ethics, dual-use and safe release".
