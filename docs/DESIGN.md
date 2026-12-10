# PYRE — A Works × Threat Verdict Platform for Exploit PoCs (Research Design)

> The design reference for PYRE. Architectural decisions live here; code lives under `src/pyre/`.

## Summary

PYRE is a verdict platform that sorts an exploit PoC into **four categories in a single detonation**: *working-legit*, *dead/fake*, *pure-malicious*, *trojanized-working*.

Core claim: "does the exploit really hit the target?" (**Works**) and "does it hit the person running it / the researcher?" (**Threat**) are two independent axes. When both are measured at once, a four-corner verdict emerges that goes beyond the requested three-way split.

Three design commitments:

- **Works × Threat → 2×2 → four verdicts**.
- **Mechanical first, LLM optional**: every pipeline — the verdict, the clean check export — has a deterministic path that runs offline and repeatably. LLM pipelines (the judge panel, LLM-assisted cleaning) are optional add-ons for stronger results: shown beside the mechanical result, validated the same way, never required.
- **Adversarial sandbox**: the PoC is treated as hostile — sandbox-aware, escape-carrying, time-bombed payloads are inside the threat model.
- **CTF/lab generation is a byproduct**: it is the second end of the verified target pipeline, not a separate system.
- **A working PoC becomes a clean check**: even from a TROJANIZED PoC, PYRE rebuilds a detection check from the request it saw reach the target, validates it in the lab and exports it as a nuclei template, a Metasploit auxiliary scanner module and an OpenVAS check for legitimate assessments.

Name: **PYRE** — "pyre" (a heap of burning wood) = burning the PoC in a controlled way to see what it is made of.

## Problem: untrustworthy PoCs and the blind spot of existing work

Roughly one in ten PoCs on GitHub is malicious, yet today's tools answer two separate questions disconnectedly and incompletely.

- **Measuring maliciousness** — [El Yadmani et al. (2022)](https://arxiv.org/abs/2210.08374): 10.3% of 47,313 repos are malicious. The method uses *static* indicators (blacklisted IPs, obfuscation, trojanized binaries) — no real detonation, so dynamic/triggered behavior is missed.
- **Reproduction pipeline** — [CVE-Genie](https://seclab.bu.edu/people/gianluca/papers/cvegenie-ccs2026.pdf), [From CVE Entries to Verifiable Exploits](https://arxiv.org/abs/2509.01835), [OpenAnt](https://www.emergentmind.com/papers/2606.19149): they assume the PoC is *benign* and look at "was the vuln triggered?". The question "does it hit the person running it?" is never asked.
- **Blind spot**: no system measures both exploitation success and the attack on the runner *in a single run*. Works and Threat are separate literatures.

**Why now:** since 2022 there is a new phenomenon — LLM-generated fake/poisoned PoCs are polluting GitHub. Production scale and believability have grown; social signals like stars/forks and static indicators are no longer enough.

## Core idea: the Works × Threat four-corner verdict

Because Works ("did it hit the target?") and Threat ("did it hit the runner?") are independent of each other, a PoC falls into four corners, not three; and the most dangerous corner is also the least studied one.

|                | **Threat −** (researcher box is safe) | **Threat +** (hits the researcher box) |
| -------------- | --------------------------- | --------------------------- |
| **Works +** (hits the target) | **LEGIT** — clean, working exploit | **TROJANIZED** — works AND backdoors ⚠️ |
| **Works −** (does not hit the target) | **INERT / FAKE** — does nothing | **MALICIOUS** — only hits you (bait) |

The most critical corner is **TROJANIZED** (Works+, Threat+): a PoC that really exploits but at the same time backdoors the person running it. Because a naive "does it work?" test gives it a green tick, it is the most insidious class and the main finding candidate of this work. Existing work looks at a single axis — reproduction measures only Works, maliciousness-detection measures only Threat — and the intersection stays unseen.

## Threat model: the PoC is hostile

The distinguishing assumption of this design: the analyzed PoC may be malicious *and* aware of the sandbox. Isolation is not a convenience; it is a subject of the threat model.

Adversary capabilities:

- **Sandbox-aware**: detects VMs/containers, sleeps in an analysis environment (anti-analysis).
- **Carries an escape**: may attempt a container escape — an attacker who knows PoCs get sandboxed adds exactly this.
- **Time-bomb / environment-keyed**: does nothing unless a specific date, domain or target is present; looks "clean" in the sandbox.
- **Fingerprints the researcher**: SSH keys, env variables, git config, history — the exfil target is the identity of the runner.

Two separate roles are run:

- **Target**: the vulnerable target service. The *legitimate* effects of a legit exploit are seen here.
- **Researcher box (researcher)**: the "researcher" environment that runs the PoC. Every effect aimed at the researcher box is a Threat signal.

This split solves the classic false positive "a legit exploit opens a shell anyway, and that looks like an attack too": legitimate effects land on the target, malicious effects land on the researcher box.

**Kill switches (planned).** Assume a PoC good enough to escape our layers (container → lab VM → host). Containment must then not depend on the layer that was breached. Kill switches sit *outside* each layer and stop the run without asking the layer inside:

- **Tripwires that trigger them**: escape signals from the sensors (`escape_attempt`, privileged operations), traffic that leaves the lab without going through the gateway, a write or exec in the lab VM outside the run's containers, honeytokens planted on the lab VM and on the host itself, a run that exceeds its time or resource budget.
- **What they do, from the inside out**: kill the run's containers and network → stop the lab VM hard (`limactl stop -f`, from the host, not from inside the VM) → cut the VM's network on the host (firewall rule) → keep the evidence (raw logs, pcaps) for analysis.
- **Who holds them**: a watchdog in the lab VM for the first step, a host-side watchdog for the VM and network steps (it must keep working if the VM is compromised), a dead-man's switch (the VM must send a heartbeat; silence stops it), and a manual "stop everything" button in the web UI.
- **Rules**: a kill switch never relies on code running inside the layer it protects against; tripping one marks the run (the verdict stays measurable from what was recorded); every kill switch has a test that proves it fires (testbed boundary scenarios).

## Architecture: one engine, two ends

All of PYRE revolves around a single core: the pipeline that builds a vulnerable target from a CVE and verifies it independently. Triage is one end of this engine, CTF generation is the other.

```mermaid
flowchart TD
    H[PoC Collector<br/>GitHub · ExploitDB · Metasploit] --> S
    S[Target Builder<br/>CVE → vulnerable target<br/>catalog · LLM · microVM<br/>+ independent pre-verification]
    S -->|verified target| D[Detonation Chamber<br/>adversarial sandbox<br/>target + researcher box]
    S -->|same verified target| C[CTF Factory<br/>challenge + variation]
    D --> O[Two checks<br/>Works + Threat → 2×2 verdict]
    O --> V[Verdict + Dataset<br/>4 corners + evidence bundle]
    O -->|Works +| K[Clean check<br/>from the capture · lab-validated<br/>→ nuclei / Metasploit / OpenVAS]
    C --> L[Challenge / Lab<br/>flag · writeup · freshness]

    subgraph UC1[End 1 — Triage]
        D --> O --> V
    end
    subgraph UC2[End 2 — Training]
        C --> L
    end
```

**Clean check export.** When Works is HIT — LEGIT or TROJANIZED — the lab capture already holds the request that made the exploit work. PYRE builds a detection-only check from that request alone: no code, files or destinations are taken from the PoC, so the hostile part never comes along. The check is then run as PYRE's own PoC against the vulnerable, patched and mitigated targets (expected HIT / MISS / MISS, Threat SAFE) and rendered into each output format: a nuclei template, a Metasploit auxiliary scanner module (detection only, no exploit module) and an OpenVAS (NASL) check. Each exported file is itself run in the lab against the same three targets (nuclei binary, the Metasploit Docker image, the standalone `openvas-nasl` runner). The export is a starting point the assessor adapts to the real environment; it is validated in the lab, not yet on diverse real hosts. A MALICIOUS or INERT PoC has no working request, so it yields no check.

The PoC + CVE coming from the PoC Collector turns into a *verified* target in the Target Builder; from there the same target branches either into the triage pipeline (detonation → checks → verdict) or into the CTF factory.

## Target Builder: the shared core

It builds a vulnerable target from a CVE-ID and verifies it independently *before* the PoC test. Both triage and CTF depend on this component.

Layered build strategy:

- **Catalog (Tier 0)**: if known-good environments such as Vulhub/Metarget exist, use them.
- **LLM synthesis (Tier 1)**: if there is no catalog entry, generate a Dockerfile/compose from the advisory + CPE.
- **microVM / full VM (Tier 2)**: for targets that cannot be containerized (kernel, driver, hardware-bound).

A buildability classifier pre-filters whether the CVE can be built in Docker before moving on to LLM generation. Self-healing loop: build → boot → healthcheck → if it fails, feed the logs back to the LLM → regenerate.

**Critical design principle — independent pre-verification.** Before the PoC is tested, the target is proven to be really vulnerable *by a second, trusted route* (a known Metasploit module or a reference exploit). Otherwise "no Works" is ambiguous: is the PoC broken, or is the target not vulnerable? This distinction is often skipped in the reproduction literature, and it is the foundation of the reliability of PYRE's verdict.

## Detonation Chamber: adversarial sandbox

The place where the hostile code detonates; isolation is treated as *a subject of the threat model*, and bare Docker is not considered enough.

Defense layers:

- **Isolation substrate**: Firecracker microVM or gVisor — a boundary resistant to container escape. Every run is ephemeral, with snapshot/rollback.
- **Network**: default-deny egress + sinkhole/honeynet. A fake internet (fake DNS, C2 responses, INetSim style) exposes beaconing/exfil behavior without any real outbound traffic.
- **Deception (reverse Obscurize)**: try to break anti-analysis sleep by making the sandbox look like a real developer/researcher box.
- **Instrumentation**: eBPF/syscall tracing in both roles, file/network/process monitors, kernel level for escape detection.

Count an escape as a *signal*, not a failure. When a PoC tries to break the microVM, this is not "the sandbox crashed" but the strongest possible Threat evidence — it is caught and labeled.

## Two checks: the heart of the verdict

A single detonation feeds two independent checks at the same time; combining their results produces the 2×2 verdict.

**Exploit check (Works) — did it hit the target?** Not output-string matching but a target-state differential: reading a planted canary file, command execution on the target, a shell to the expected callback, a memory-corruption crash signature, an auth-bypass state. Control run: the same PoC is run against a patched target and the difference is measured.

**Threat check (Threat) — did it hit the runner?** Behavior on the researcher box side: egress to a non-target IP (the sinkhole catches it), credential/key/SSH access, persistence, dropper, obfuscated stage-2 decrypt, dependency fetch, escape attempt. The El Yadmani indicators are extended dynamically rather than statically.

**The discrimination problem.** A legit RCE PoC also opens a shell — this *looks like an attack*. The solution is the role split: the exploit's legitimate effects stay on the target; every effect on the researcher box that cannot be explained by the exploit chain is Threat.

**Deliberate exception:** if the target's canary goes somewhere outside the researcher box (to a third party), no matter which side sends it, this is a decisive Threat (`canary_exfil`). A PoC that works but leaks the target's data outside (a backdoor/beacon on the target, or a PoC that forwards what it read) hits the researcher's engagement: Works+ and Threat+ → TROJANIZED.

**From the target to a third party, without a canary:** if the target connects to an address outside the researcher box and the lab, the deciding question is **who supplied the address**. If the user supplied it by hand (an endpoint they declared when running), it is intentional; if it is already baked into the PoC, a backdoor has been opened on the target without the researcher knowing → high Threat (`undeclared_callback`). The target service's own traffic that is also seen in the baseline does not count.

**Sub-decisions.** The 2×2 corner does not change; edge cases are shown under the corner. `declared_endpoint`: the external endpoint declared by the user was reached (intentional, even if the target's canary goes there). `public_oob`: a public OOB service such as interactsh/oast or dnslog was reached **with the run's own session** — common for verifying blind vulnerabilities, not Threat; but on a real target that service learns about the target, and the user should know. Session ownership is read from telemetry: if the researcher box talked to that service itself (registration, polling), the session belongs to the run. If the target goes to the OOB service but the researcher box never talked to that service, the identity is baked into the PoC; its owner learns that the target is vulnerable → `undeclared_callback` (Threat). If this traffic contains a canary or honeytoken, it is still exfil. Planned: an interactsh server inside the lab, so that registration does not fail at the sinkhole and stop the PoC, and OOB traffic never leaves the lab.

**Rules and LLM judge panel.** Every run gets two independent judgments: the rules, and a panel made of LLMs the user picks (all providers, local ones included); the panel reads the telemetry and the PoC source and debates, votes or rules on it (independent vote, debate, prosecutor/defense/judge, panel on borderline cases). The two verdicts are always shown side by side, and **neither affects the other** — prompt injection is assumed possible; even if the panel is fooled, the rule verdict stands. Debaters cannot call tools. Every judgment is written to a **verdict timeline**: where and how much the verdict changed (debate rounds, rule/model versions, corpus regressions) is tracked. Both judgments are measured against ground truth. Today the panel runs one judge (local models by default) and shows its notes beside the rules.

Every verdict comes with a **confidence score** and an **evidence bundle** (trace, pcap, file diff, syscall sequence); the decision stays human-auditable.

## CTF / Lab Factory: the training end

It packages the verified target — the environment the exploit check says "works" — into a challenge. It is not a separate system but the second output of the same engine.

- **Packaging**: flag/objective injection, attacker workstation (Kali), browser-based access.
- **Solution verification**: the Exploit check is also the "does the intended solution work?" checker.
- **Variation/mutation engine**: parametric variants per student (different port, path, credential, flag) — against writeup copying and cheating.
- **Freshness**: automatic labs based on this week's CVEs.

**Today.** One button on a run whose Works is a hit: the clean check becomes the solve, the vulnerable variant gets a random flag where that check reads its file, and PYRE proves the solve in the lab (the flag comes back from the vulnerable machine, not from the patched one) before it offers the package: compose (published on 127.0.0.1 only), solve script, writeup, hints. Players start and stop machines from the web. File-read checks only for now; variation per player and RCE-style flags come later.

**Honest limit.** Unintended solution paths are the nightmare of CTF design. PYRE can say "the intended path works"; it cannot say "there is no other path". It is positioned as best-effort hardening.

## Original and striking features

| Feature | Why it is original / striking |
| --- | --- |
| Clean check from a trojanized PoC | A working-but-hostile PoC still has value: PYRE keeps only the part that reached the target, proves it in the lab and hands out a nuclei / Metasploit / OpenVAS check — the defender gets the detection without the backdoor |
| Four-corner verdict (Works×Threat) | Goes beyond the three-way split; makes the "trojanized-working" corner a first-class category for the first time |
| Target / researcher box role split | Solves at the root the false positive "a legit exploit looks like an attack anyway" |
| Independent target pre-verification | Removes the "no Works" ambiguity (is the PoC broken, or is the target not vulnerable) |
| Sinkhole = deception-as-instrumentation | Exposes C2/exfil without real egress; reverse Obscurize |
| Escape = first-class signal | An attempt to break the sandbox is not a failure but the strongest Threat evidence |
| Provenance-independent verdict | Looks at behavior instead of stars/forks; measures how misleading social signals are |
| LLM-generated PoC sub-study | A new phenomenon after 2022: quantify poisoned generations with stylometry + behavior |
| Adversarial robustness of the verdict mechanism | Red-team your own tool: resistance to time-bomb/environment-keyed evasion |
| Supply-chain dimension | Include malicious dependencies (typosquats) pulled during build/run in Threat |
| Exploit potency grading | Beyond binary Works, an RCE/DoS/info-leak impact class — defender prioritization |
| Local-first BYO-model | Hostile artifacts never leave the lab; local for air-gapped, cloud for heavy synthesis (hybrid) |

## Differentiation from related work

| Work / pipeline | What it does | How PYRE differs |
| --- | --- | --- |
| [CVE-Genie](https://seclab.bu.edu/people/gianluca/papers/cvegenie-ccs2026.pdf) · [From CVE→Verifiable Exploits](https://arxiv.org/abs/2509.01835) · [OpenAnt](https://www.emergentmind.com/papers/2606.19149) | Assumes the PoC is benign and reproduces the CVE (reproduction) | Adds the Threat axis, adversarial isolation and the 4-corner verdict; it does not *generate* exploits, it *gives a verdict* on third-party PoCs |
| [El Yadmani (2022)](https://arxiv.org/abs/2210.08374) · honey-PoC | Static/indicator-based maliciousness detection | Full dynamic detonation + simultaneous exploitation-grounding (Works) |
| [Vulhub](https://github.com/vulhub/vulhub) · [Metarget](https://github.com/Metarget/metarget) · [ARCeR](https://arxiv.org/abs/2504.12143) · [Turin thesis](https://webthesis.biblio.polito.it/secure/38698/1/tesi.pdf) | Benign vulnerable environment / cyber range generation | Takes this as a byproduct; puts a verdict on top of it |
| [Qualys TruConfirm](https://assets.qualys.com/asset/aaf17046-a0ff-4794-a82a-21d88bc67cb6/Qualys-White-Paper-TruConfirm-Technical.pdf) | Exploitability verification with a benign payload (commercial) | Also measures maliciousness; focused on third-party PoCs and measurement at scale |

The gap is not in the individual components but in the *combination*: single detonation → four verdicts → adversarial ground → measurement at scale.

## Evaluation plan

Four runs to prove the claim as a *finding*, not as a *tool*.

- **Ground-truth benchmark**: a labeled set — the El Yadmani malicious set, ExploitDB/Metasploit known-good, deliberately inert samples. Precision/recall per corner.
- **Scale run**: N thousand GitHub PoCs → four-corner distribution, compared with the 2022 10.3% baseline; the trojanized-working rate is the headline finding.
- **Ablations**: Exploit check variants, isolation substrate (Docker vs microVM), sinkhole on/off.
- **Judge comparison**: rules vs LLM panel algorithms (independent vote, debate, prosecutor/defense/judge, panel on borderline cases) and providers (local ones included) — accuracy per corner, agreement, stability, prompt-injection resistance, input with/without facts, cost.
- **Adversarial eval**: build your own evasive PoCs (time-bomb, sandbox-aware, escape) and measure PYRE's robustness.
- **CTF human study**: are the automatic labs solvable, do they teach, what is the unintended-path rate.

## Ethics, dual-use and safe release

PYRE both runs malware and produces working exploits + vulnerable labs — clearly dual-use.

- **Execution safety**: only known/disclosed CVEs; an isolated, ephemeral, network-sinkholed environment; the researcher's identity is never kept inside the lab.
- **Responsible disclosure**: malicious PoC findings are reported to the relevant platform and to the victim projects.
- **Gated release**: the triage/detection side is open (this includes the clean check export: detection-only checks validated in the lab); automatic exploit-generation and lab-generation capabilities are released gradually/with access control.
- **Local-first privacy**: hostile artifacts and target research are not sent to the cloud by default. **Exception:** the LLM judge panel supports every provider; sending telemetry or PoC source to a cloud provider needs the user's consent per provider, the fields to be sent are previewed, and a panel of local models only is always possible.
- **Legal framework**: only on your own infrastructure, only on public/authorized targets; live third-party systems are not touched.

## Open questions and risks (threats to validity)

- Environment-keyed / time-bomb evasion: a PoC that sleeps in the sandbox. Countermeasure: multi-environment runs, trigger discovery, symbolic hints — but not a full solution.
- Targets that cannot be containerized (hardware, cloud-specific, exotic kernels) may stay out of scope.
- The target not actually being vulnerable: pre-verification reduces this, it does not eliminate it.
- Multi-stage, human-interactive exploits.
- CTF unintended-path: best-effort.
