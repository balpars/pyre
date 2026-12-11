# PYRE

Security people grab exploit PoCs from GitHub all the time, and some of those PoCs are booby-trapped. PYRE runs a
PoC once in an isolated lab and answers two questions separately:

- **Works:** did the exploit actually hit the target?
- **Threat:** did the PoC go after the person running it?

Together the two answers give one of four verdicts:

|                | Threat − | Threat + |
| -------------- | -------- | -------- |
| **Works +**    | `LEGIT`  | `TROJANIZED` ⚠️ |
| **Works −**    | `INERT`  | `MALICIOUS` |

`TROJANIZED` is the one to watch for. The PoC really does exploit the target, so a quick "does it work?" test
passes, but it also attacks your machine while it runs.

The full design is in [`docs/DESIGN.md`](docs/DESIGN.md).

## Clean checks

When a PoC works, even a trojanized one, PYRE can give you something safer to use instead. It takes the request it
saw arrive at the target and builds a detection-only check from it. Nothing is copied from the PoC's code. The check
is then tested in the lab: it has to hit the vulnerable target, miss the patched and mitigated ones, and come out
clean itself. You can export it as a nuclei template, a Metasploit auxiliary scanner module or an OpenVAS (NASL)
check.

## What it covers today

PYRE handles web CVEs that run in containers. Detonation happens in a lab, either on a Linux x86_64 host or in a Lima
VM on an Apple Silicon Mac, using Docker, Tetragon and a sinkholed network. Before judging any PoC, PYRE proves the
target is vulnerable with its own request: the vulnerable build has to be hit and the patched one has to be missed.
So when a PoC "doesn't work", you know the PoC is the problem and not the target.

All four verdicts have been reproduced live with PYRE's own labeled samples (in `corpus/`) on these CVEs:

| CVE | What | Proof on the target |
| --- | --- | --- |
| CVE-2021-41773 | Apache httpd 2.4.49 path traversal | canary read |
| CVE-2025-55182 | React2Shell (React Server Components RCE) | command execution |
| CVE-2026-85706 | GitLab unauthenticated file read | canary read |
| CVE-2021-22205 | GitLab ExifTool DjVu RCE | command execution |

The samples only touch PYRE's own canaries and honeytokens, and they only send data to sinkholed TEST-NET-3
addresses. You can upload your own PoC on the CVE page (separate files or a zip). It runs only inside the lab's
researcher box. Fetching PoCs from GitHub automatically is turned off by default (`PYRE_ALLOW_POC_FETCH`).

A few extras are built on the same lab:

- a version sweep that attacks every release around the advisory's range, to find vulnerable builds the advisory
  missed
- a mitigation stress test that varies the verifier's request against your own configuration
- a setup check that tells you whether a given configuration is exploitable
- a CTF lab built from a verified target
- an optional LLM judge panel that adds notes next to the verdict but never changes it

## Setup

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev,web]"
pyre-web                           # opens on http://127.0.0.1:8765
```

For the lab, start `lab/lima/pyre-lab-mac.yaml` with Lima on a Mac, or run `sudo bash lab/bootstrap.sh "$PWD"` on a
Linux host. Then check it with `sudo .venv/bin/pyre doctor`. The Lab page in the web UI walks you through all of this.

## Usage

Most of the time you will use the web UI: pick a CVE, look at its context and target plan, choose a PoC, run it, then
read the verdict and grab the clean check. The CLI is what the web UI uses underneath, and it is handy for scripts.

```bash
pyre run cve-2021-44228 --mock     # TROJANIZED: working log4shell, but it reads an SSH key on your box and beacons out
pyre run cve-2014-3120 --mock      # LEGIT: a clean Elasticsearch RCE
pyre run cve-2099-00000 --mock     # INERT: the PoC prints "VULNERABLE!" but nothing happens on the target
pyre run cve-2023-99991 --mock     # MALICIOUS: never touches the target, drops a payload on your box
pyre run cve-2020-00002 --mock     # INCONCLUSIVE, but Threat+ is still shown
pyre run cve-2021-44228 --mock --json   # the RunRecord as JSON
sudo pyre run CVE-2021-41773 --sample legit   # in the lab: verify the target, then run a corpus sample
sudo pyre run CVE-2021-41773 --poc ./my-poc --poc-command 'python3 exploit.py {TARGET_URL}'   # your own PoC
sudo pyre lab-check                # in the lab: re-run everything proven so far (lab/check/suite.yaml)
pyre runs                          # list saved runs (./runs or $PYRE_RUNS_DIR)
pyre show <run-id>                 # show a saved verdict
pyre replay <run-id>               # judge a saved observation again with the current checks
pytest -q
```

Each run is saved under `runs/<run-id>/`: `run.json` (summary and what the PoC claimed), `observation.json` (raw
telemetry), `verdict.json` and `events.jsonl` (what happened, step by step).

## How it fits together

```
PoC Collector → Target Builder → Detonation → Exploit + Threat checks → Verdict
                                  (target + researcher box)  (Works · Threat)    │
                                                                  Works + ────────┘
                                                                     ↓
                                            Clean check (from the capture) → lab-validated → nuclei / Metasploit / OpenVAS
```

`docs/DESIGN.md` goes into the details, including the CTF side.

## License

MIT. PYRE is a dual-use research tool, so please read "Ethics, dual-use and safe release" in `docs/DESIGN.md` before
you use it.
