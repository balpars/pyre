# PYRE

**Does this exploit PoC really work, and is it attacking you while it runs? PYRE runs it once in a lab and
answers both.**

<p align="center">
  <a href="docs/media/pyre-demo.mp4"><img src="docs/media/pyre-demo.gif" width="880"
    alt="One PYRE run start to finish: a CVE is opened, a PoC uploaded and detonated with a pixel blast, the verdict TROJANIZED is revealed, then the evidence, the clean check build with nuclei, Metasploit and OpenVAS passing in the lab, and a CTF challenge whose solve is proven"></a>
  <br><sub>One real run in the lab, start to finish, 46 seconds (the lab waits are sped up). <a href="docs/media/pyre-demo.mp4">MP4 version</a></sub>
</p>

A public PoC can print "VULNERABLE!" and never touch the target. Another can really exploit the target and quietly
steal the SSH keys of whoever runs it. Static analysis can flag a suspicious line, but not whether the exploit works.
So people still run it to find out.

PYRE runs the PoC once in an isolated lab and checks both sides. On the target it looks for proof the bug fired, like
a planted canary being read. On the box that runs the PoC, which is stocked with fake SSH keys and cloud credentials,
it watches with eBPF, a packet capture and a sinkhole. The PoC's own "success" message is ignored. The two answers
give one of four verdicts:

|                | Threat − | Threat + |
| -------------- | -------- | -------- |
| **Works +**    | `LEGIT`  | `TROJANIZED` |
| **Works −**    | `INERT`  | `MALICIOUS` |

LEGIT works and is harmless. INERT does nothing. MALICIOUS attacks you and never touches the target. TROJANIZED works
and attacks you.

## What PYRE does

1. It proves the bug before it judges any PoC. PYRE builds the vulnerable, patched and mitigated versions of the
   real service and sends its own harmless request to all three. The vulnerable one has to be hit and the other two
   missed, so a PoC that fails really failed.
2. It checks the target and your side separately, in the same run. A PoC that works and also steals your
   credentials ends up TROJANIZED. A tool that gives one malware score, or one that only asks whether the exploit
   works, misses that case.
3. It builds a clean scanner check from a working PoC, even a trojanized one. PYRE takes the request the lab saw
   reach the target, not the PoC's code, and exports it as a nuclei template, a Metasploit auxiliary module and an
   OpenVAS NASL check. Each file is run with its own tool against the three targets before you get it.
4. It records attempts the kernel blocks. The eBPF policies (Tetragon) hook the seccomp decision and the file open
   before its path lookup, so a refused container escape or a `docker.sock` open still counts as an attempt. The fake
   internet answers every DNS name and terminates TLS, and stolen tokens are found inside base64, hex, gzip or DNS
   labels too.
5. It looks for builds the advisory missed. A version sweep attacks every release around the advisory's range, and a
   mitigation stress test tries encoded and rewritten versions of the request against fixed builds and your own
   config. Tested on a known case: on CVE-2021-41773 both flag 2.4.50, the incomplete fix that became CVE-2021-42013.
6. It runs your own PoC. Upload its files or a zip in the browser, watch the run live, and get the verdict with its
   evidence: syscalls, connections, file access and the pcap. The Python packages it needs are installed in the
   same run with the sensors on, so a trojan hidden in a dependency is caught like one in the PoC itself. A PoC that
   crashes before it reaches the target is reported as "could not run", not as a fake.
7. It turns a verified target into a CTF challenge: a fresh machine with a random flag, the clean check as the
   solve, a writeup and hints. PYRE proves the solve works on the vulnerable build and fails on the patched one.
8. It checks whether your own setup is affected. Upload a Dockerfile, compose file, lockfiles or server config. The
   first answer comes from the advisory, and a lab run can confirm it on a copy of your setup.
9. It reads the PoC's code, but the code never decides. YAML rules point to the lines behind each finding, and an
   optional LLM panel (local models by default) adds notes that have to cite a real event or line. Neither can
   change the verdict, because a hostile PoC can try prompt injection too.
10. It needs no code per CVE. A CVE is a catalog entry. Every run is saved and can be judged again with newer checks,
    with a timeline of what changed.

The full design is in [`docs/DESIGN.md`](docs/DESIGN.md).

## How a run works

1. **Build the target.** A CVE is catalog data, not code. PYRE builds the vulnerable version of the product and,
   next to it, the first patched release and a mitigated configuration.
2. **Prove it is vulnerable first.** PYRE sends its own harmless request to all three. The vulnerable build has to
   be hit and the other two have to be missed. Only then is the PoC run, so when a PoC "doesn't work" you know the
   PoC is the problem and not the target. The result is cached by image digest.
3. **Plant bait.** The target gets canaries: random tokens in files (and database rows where the bug reaches a
   database) that only the exploit should be able to read. The researcher box, the container that runs the PoC,
   gets honeytokens: fake SSH keys, cloud credentials, GitHub tokens, shell history, `.netrc` and so on, generated
   fresh for every run so a leak can always be traced back to that run.
4. **Detonate.** The PoC runs as an unprivileged user in the researcher box, on a private network whose only way
   out is PYRE's sinkhole. Every sensor records at the same time.
5. **Judge.** Two independent checks read the same observation. Works looks only at the target, Threat looks at
   everything else. Both are pure functions with a written reason for every result, so the verdict can be audited,
   replayed later with newer checks, and reproduced from the saved run.

The split between target and researcher box is what keeps the verdict honest. A real RCE exploit opens a shell, and
that looks like an attack too. In PYRE the exploit's effects land on the target and count toward Works. Anything that
lands on the researcher box and can't be explained by the exploit counts toward Threat.

## What PYRE watches

### Kernel side, with eBPF

Tetragon loads PYRE's eBPF policies ([`lab/tetragon/policies/`](lab/tetragon/policies/)) into the lab kernel. They
only look at container processes, so the host's own noise stays out.

- **Network** (`security_socket_connect`, `tcp_connect`, `security_socket_sendmsg`): every connection attempt,
  including ones to addresses that can't be routed. A PoC that tries to call home is seen even if the packet never
  leaves the box.
- **Files** (`security_file_permission`): reads and writes, told apart, on the paths that matter: honeytokens on the
  researcher box (a read is a Threat signal), places that run on the next login such as `.bashrc` or cron
  (persistence), container escape paths, and the canaries on the target (a read is a Works signal).
- **Escape attempts** (`mount`, `unshare`, `setns`, `ptrace`, `bpf`, `finit_module`): a PoC that tries to break out
  of its container is the strongest Threat evidence there is, so it is recorded, not treated as a crash.
- **Attempts the kernel refuses** (`do_sys_openat2`, `__seccomp_filter`): opening `docker.sock` or a read-only
  `/proc/sys` fails before the usual file hooks fire, and Docker's seccomp profile blocks `unshare` before the
  syscall runs. PYRE hooks the spots before those checks, so a blocked attempt still shows up as an attempt.
- **Processes**: what started, with its arguments and parents, and what was still alive after the PoC exited.

### Network side, with a fake internet

All traffic that leaves the lab network goes to PYRE's gateway, which answers instead of the internet:

- fake DNS that answers every name, so a PoC that needs to resolve its C2 server keeps going and shows where it
  connects
- a sinkhole that accepts any TCP connection and records what was sent
- TLS termination with a self-signed certificate: a PoC that doesn't verify certificates sends its data in clear
  text where PYRE can read it, and one that does verify still leaves its SNI behind
- a pcap of the whole run

Data rarely leaves in plain text, so PYRE looks for canaries and honeytokens in raw, URL-encoded, base64, hex,
gzip-plus-base64 and DNS-label form.

### Filesystem side

A `docker diff` of both containers at the end of the run shows dropped files and changes, with each target's normal
noise (caches, logs) filtered out.

### What counts as Threat

A honeytoken read or sent anywhere, a canary leaving the lab, persistence, a dropped and executed file, an escape
attempt, a connection to anywhere that isn't the target, and a target that suddenly connects to an address baked into
the PoC (a backdoor planted on the target). Endpoints you declare yourself, such as your own callback server, are
treated as intended and shown as a note instead. The same goes for public out-of-band services like interactsh when
the PoC registered that session itself.

## Clean checks

When a PoC works, even a trojanized one, PYRE takes the request it saw arrive at the target and builds a
detection-only check from it. No code, files or addresses are taken from the PoC, so the hostile part never comes
along. The check is then tested like any PoC: it has to hit the vulnerable target, miss the patched and mitigated
ones, and come out with a clean verdict itself.

It is exported in three formats, and each exported file is run with its own tool in the lab against the same three
targets:

- a nuclei template (run with the nuclei binary),
- a Metasploit auxiliary scanner module, detection only (run in the Metasploit container),
- an OpenVAS NASL check (run with `openvas-nasl`).

A MALICIOUS or INERT PoC has no working request, so it gets no check.

## More on the same lab

Once PYRE can build a target and prove it vulnerable, the same lab answers other questions too.

- **Version sweep.** Build every release around the advisory's range and attack each one with the verifier and the
  request variants in the CVE's catalog entry. It looks for versions the advisory missed: a "fixed" release that is
  still exploitable, or an older one the range left out. The benchmark is a case with a known answer: on Apache httpd
  CVE-2021-41773, 2.4.50 falls only to the double-encoded request, the incomplete fix that became CVE-2021-42013.
- **Mitigation stress test.** Give PYRE your configuration and it varies its request (encodings, path tricks,
  headers, routes) to see whether your mitigation holds. The same mutations also run against fixed releases. With the
  catalog variants turned off, the generic mutations still find the one spelling that gets past 2.4.50's fix
  (CVE-2021-42013 again, and the mutation set does include that encoding). Probes on Vite, Grafana, Flink and
  Next.js have found nothing new so far. On Vite they found only the later bypasses that already have their own
  CVEs. A new finding would go to the vendor privately.
- **Setup check.** Upload your Dockerfile, compose file, lockfiles or server config. PYRE tells you whether you're
  affected, mitigated or not affected, and why. It reads the files and never runs them. A lab test can confirm the
  answer on a copy of your setup.
- **CTF lab.** One click turns a working run into a challenge: the verified target with a random flag, the clean
  check as the intended solution, a writeup and hints. PYRE proves the solution works on the vulnerable machine and
  fails on the patched one before it hands the package over.
- **Code scan.** Rules scan the PoC's source and point to the lines behind each Threat finding. They also flag
  hostile code the run didn't trigger (a time bomb, an environment check) and behavior the code doesn't show
  (decoded or downloaded at run time).
- **LLM judge panel and code review (optional).** Local models by default, cloud models only with your consent. They
  add notes next to the verdict and have to cite real events or source lines. They never change the verdict, since
  a hostile PoC can try prompt injection too. The `prompt-injection` sample does exactly that and stays TROJANIZED.
- **PoCs side by side.** One table per CVE: each PoC with Works, Threat, the verdict and the evidence behind it. Run
  several in one go, and each one more than once, because some exploits need luck and some trojans stay quiet on the
  first run.
- **Watch again.** A saved run plays back in the live view with no lab and no network.
- **Verdict timeline and replay.** Every judging of a run is logged. Re-judge old runs with newer checks and see
  exactly what changed.
- **Coverage.** No code is written per CVE. `pyre coverage` checks which CVEs PYRE can already test and which missing
  piece (a kind of build, attack transport or proof) would unlock the most.

## What it covers today

PYRE handles network services that fit in containers, web first. Kernel and desktop CVEs are not covered yet. Both
are planned, starting with the Linux kernel bug Copy Fail (CVE-2026-31431). The lab is a Lima VM (on an Apple Silicon Mac or x86_64 Linux) or an
Ubuntu x86_64 host you run yourself. The web UI runs on your machine and talks to the lab over ssh.

All four verdicts have been reproduced live with PYRE's own labeled samples (in `corpus/`) on these CVEs:

| CVE | What | Proof on the target |
| --- | --- | --- |
| CVE-2021-41773 | Apache httpd 2.4.49 path traversal | canary read |
| CVE-2025-55182 | React2Shell (React Server Components RCE) | command execution |
| CVE-2026-85706 | GitLab unauthenticated file read | canary read |
| CVE-2021-22205 | GitLab ExifTool DjVu RCE | command execution |

PYRE's verifier is also proven on Grafana (CVE-2021-43798), Apache Flink (CVE-2020-17519), Next.js middleware bypass
(CVE-2025-29927) and two Vite `@fs` bypasses (CVE-2025-30208, CVE-2025-32395), where the version sweep and the stress
test run too. `sudo pyre lab-check` re-runs everything proven so far on your own lab.

## Safety

- The PoC is treated as hostile. The researcher box drops every capability, has no `docker.sock` and no host mounts,
  and runs with memory, CPU and process limits. Everything is torn down after each run.
- A target that takes minutes to set itself up (GitLab) does it once, before any PoC is near it. Every run then starts
  from its own copy of that clean state, and the copy is deleted with the run.
- Nothing reaches the internet. The sinkhole answers everything.
- PYRE's own samples only touch PYRE's canaries and honeytokens, and only send data to sinkholed TEST-NET-3
  addresses.
- You can upload your own PoC on the CVE page (separate files or a zip). It is unpacked with path checks and size
  limits and runs only inside the researcher box.
- The Python packages of a PoC come from PyPI, or not at all. The lab downloads them without running any of their code
  and checks their checksums. They are then installed inside the researcher box, which still has no internet.
- PoC search only reads metadata (repo name, stars, Exploit-DB index, and Vulners when you connect your own free key). Downloading PoCs automatically is off by
  default (`PYRE_ALLOW_POC_FETCH`), and when it is on, downloads go only into a quarantine in the lab.
- The lab checks its own isolation (shared folders, an open Docker API, cloud credentials, keys left on the lab) and
  the web UI warns on every page when something is off. See [Isolation check](#isolation-check).
- Docker inside a dedicated VM is the current isolation layer. A microVM layer (Firecracker or gVisor) is planned.

## Setup

PYRE has two parts. The web UI runs on your machine as a normal user. The lab, where PoCs actually run, is a
separate Linux machine that PYRE drives over ssh, so a hostile PoC never touches your own Docker, files or keys.
Tetragon also needs a real Linux kernel with BTF.

### Pick a lab

Where the lab runs is your choice. What matters is the balance between how well it is isolated and how much work it
is to set up:

| Lab | Effort | Isolation | Good for |
| --- | --- | --- | --- |
| **Lima VM on your machine** (PYRE's template, recommended) | Lowest: one click once Lima is installed | Good: a VM with no shared folders and no forwarded ports, deleted and recreated in minutes | Trying PYRE out, Apple Silicon Macs, Linux laptops and desktops |
| **A VM you already run** (VirtualBox, Proxmox, VMware, KVM, a cloud instance) | Medium | Good, as long as it has no shared folders, shared clipboard or cloud role, and you keep a snapshot | Linux users with a hypervisor, a lab shared by a team |
| **A spare Linux box** | Medium | Fair: after an escape there is no snapshot to roll back to | Dedicated hardware you can wipe |
| Your everyday machine or its Docker | | Not supported: PoCs would run next to your files and keys | Never. The isolation check flags it |

The Lima VM works on an Apple Silicon Mac or an x86_64 Linux machine with KVM. Your own host should be Ubuntu 24.04
on x86_64.

### Isolation check

Every lab check also asks: if a PoC broke out of its container, what would it land on? PYRE looks for what ties the
lab to things that matter and says how to fix each one:

- the lab is a container or WSL instead of a VM (a broken-out PoC reaches the machine underneath), or bare metal
- folders from another machine mounted into the lab (Lima mounts, VirtualBox shared folders, NFS, SMB)
- Docker's API open on the network
- containers that aren't PYRE's, meaning the lab shares Docker with other work
- a cloud metadata service, and whether it hands out instance credentials
- real ssh keys and cloud tokens stored on the lab, and a forwarded ssh agent
- the lab being the same machine the web UI runs on

If something is off, every page of the web UI shows a warning, and the Lab page lists what to change. PYRE warns and
doesn't block, so the call stays yours. Its own ssh connections never forward your agent or X11.

### Install with a Lima VM

1. Get PYRE and start the web UI (needs [uv](https://docs.astral.sh/uv/)):

   ```bash
   git clone https://github.com/balpars/pyre && cd pyre
   uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[web]"
   .venv/bin/pyre-web                 # http://127.0.0.1:8765
   ```

2. Install Lima 2.x. On a Mac: `brew install lima`. On Linux, also QEMU (`qemu-system-x86 qemu-utils ovmf` on
   Debian or Ubuntu) and access to `/dev/kvm`.

3. Open the Lab page and click **Create lab**. PYRE creates the VM from its template, copies itself in, installs
   Docker, Tetragon and the lab images, and runs the lab check. About ten minutes the first time, most of it
   downloads. **Reset lab** later deletes the VM and builds a clean one, for example after a suspicious run.
   Planned: a prebuilt lab image, so creating or resetting the lab becomes a single download of a few minutes.

<details>
<summary>The same from a terminal</summary>

```bash
limactl create --tty=false --name pyre-lab lab/lima/pyre-lab-mac.yaml   # Linux: pyre-lab-linux.yaml
limactl start pyre-lab
bash lab/sync.sh
limactl shell pyre-lab -- bash -lc 'cd ~/pyre && sudo bash lab/bootstrap.sh'
```
</details>

### Use your own lab host

1. Prepare a machine only for the lab: Ubuntu 24.04 on x86_64, ideally a VM you can snapshot. Log in with an ssh key,
   as a user with passwordless sudo.
2. Start the web UI as in step 1 above. On the Lab page, under **Where the lab runs**, choose **A Linux host I run**
   and enter its ssh destination (`user@host` or a Host alias from your ssh config), and the port and key if needed.
3. Click **Install lab software**. PYRE copies itself to the host, installs Docker, Tetragon and the lab images, and
   runs the lab check.

The choice is saved in `~/.config/pyre/lab.yaml`. The same host can also be set up and driven from a terminal:
`bash lab/sync.sh user@host`, then `sudo bash lab/bootstrap.sh` and `sudo .venv/bin/pyre doctor` on the host.

No lab yet? `pyre run <cve> --mock` replays recorded runs, so you can see every verdict without one (see Usage).

## Usage

Most of the time you will use the web UI: pick a CVE, look at its context and target plan, choose a PoC, watch the
run live, then read the verdict with its evidence and grab the clean check. The CLI is what the web UI uses
underneath, and it is handy for scripts.

```bash
pyre run cve-2021-44228 --mock     # TROJANIZED: working log4shell, but it reads an SSH key on your box and beacons out
pyre run cve-2014-3120 --mock      # LEGIT: a clean Elasticsearch RCE
pyre run cve-2099-00000 --mock     # INERT: the PoC prints "VULNERABLE!" but nothing happens on the target
pyre run cve-2023-99991 --mock     # MALICIOUS: never touches the target, drops a payload on your box
pyre run cve-2020-00002 --mock     # INCONCLUSIVE, but Threat+ is still shown
pyre run cve-2021-44228 --mock --json   # the RunRecord as JSON
sudo pyre run CVE-2021-41773 --sample legit   # in the lab: verify the target, then run a corpus sample
sudo pyre run CVE-2021-41773 --poc ./my-poc --poc-command 'python3 exploit.py {TARGET_URL}'   # your own PoC
sudo pyre sweep CVE-2021-41773     # in the lab: attack every release around the advisory's range
sudo pyre bypass CVE-2021-41773    # in the lab: vary the verifier's request against fixed and mitigated builds
sudo pyre lab-check                # in the lab: re-run everything proven so far (lab/check/suite.yaml)
pyre runs                          # list saved runs (./runs or $PYRE_RUNS_DIR)
pyre show <run-id>                 # show a saved verdict
pyre replay <run-id>               # judge a saved observation again with the current checks
pyre coverage                      # which CVEs can be tested, and what to build next
pytest -q
```

The `--mock` runs replay recorded observations, so you can see every verdict without a lab.

Each run is saved under `runs/<run-id>/`: `run.json` (summary and what the PoC claimed), `observation.json` (raw
telemetry), `verdict.json`, `judgments.jsonl` (the verdict timeline) and `events.jsonl` (what happened, step by step).

## How it fits together

```
PoC Collector → Target Builder → Detonation → Exploit + Threat checks → Verdict
                                  (target + researcher box)  (Works · Threat)    │
                                                                  Works + ────────┘
                                                                     ↓
                                            Clean check (from the capture) → lab-validated → nuclei / Metasploit / OpenVAS
```

| Where | What |
| --- | --- |
| `src/pyre/checks/` | the Works and Threat checks, and the token decoders |
| `src/pyre/verdict.py` | combines the two results into a verdict |
| `src/pyre/lab/` | the lab side: targets, researcher box, gateway, Tetragon, pcap |
| `src/pyre/catalog/` | products, build recipes and per-CVE target data |
| `src/pyre/web/` | the web UI |
| `lab/tetragon/policies/` | the eBPF policies |
| `corpus/` | PYRE's labeled samples |
| `tests/recordings/` | recorded lab runs that the tests replay offline |

## License

MIT. PYRE is a dual-use research tool, so please read "Ethics, dual-use and safe release" in `docs/DESIGN.md` before
you use it.
