"""Coverage check: which CVEs can PYRE test with what it has, and which missing piece unlocks most?

PYRE needs no code per CVE: a CVE is data (`catalog/targets/<cve>.yaml`). Code is needed only
when a CVE needs a new KIND of something, on one of three axes:

  build      how the vulnerable target is built (one container from a Vulhub environment, today)
  transport  how the attack reaches it (HTTP requests, today)
  proof      how the target side shows the exploit worked (a command starts, a planted file
             or database row leaves, a file is written, the service crashes, today)

The proof axis is about the observable effect, not the bug type: path traversal, XXE and file
inclusion all end with the planted file leaving the target; command injection, deserialization,
template injection and an uploaded shell all end with the target running a command. Hundreds of
bug types collapse into a handful of effects.

This module classifies every CVE in a source of ready-made environments (Vulhub) on the three
axes from public data only (the environment's compose/Dockerfile and the NVD record: CWE and
description), then ranks the missing pieces by how many CVEs each one alone would make testable.
It is a heuristic for planning, not a promise: "testable" still means writing the CVE's catalog
entry (verifier request, canary), and every classification can be wrong.

The classification is pure (`classify_*`, `classify_env`, `build_report`); `gather` fetches.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from . import context, net
from .catalog import vulhub
from .lab import compose

Axis = Literal["build", "transport", "proof"]
Build = Literal["single_service", "multi_service", "needs_skipped_files", "refused"]
Transport = Literal["http", "other_protocol", "attacker_server"]
Proof = Literal[
    "command_exec",
    "file_read",
    "file_write",
    "data_read",
    "callback",
    "crash",
    "victim_browser",
    "unknown",
]

# What PYRE has today (lab-proven on real CVEs or on the testbed).
BUILT: dict[Axis, set[str]] = {
    "build": {"single_service", "multi_service"},
    "transport": {"http"},
    "proof": {"command_exec", "file_read", "file_write", "data_read", "crash"},
}

# What each missing piece would take: shown beside the ranking.
WHAT_IT_TAKES: dict[str, str] = {
    "build:multi_service": "bring up the target with its helper services (a database, a "
    "broker): fixed addresses and /etc/hosts names on the lab network",
    "build:needs_skipped_files": "the environment's Dockerfile copies, or its compose mounts, "
    "files PYRE does not download (jars, scripts, archives); needs a reviewed way to fetch "
    "build inputs",
    "build:refused": "the environment asks for privileges the lab refuses (privileged, host "
    "mounts, capabilities); usually out of scope",
    "transport:attacker_server": "the attack makes the target fetch its payload from a server "
    "the attacker runs (a JNDI/LDAP referral server): PYRE must run that server in the lab",
    "transport:other_protocol": "send the attack over a non-HTTP protocol (raw TCP, RMI, T3, "
    "AJP, Redis, ...): a verifier request type for bytes over TCP",
    "proof:data_read": "a canary inside the application's own data: a database row "
    "(`kind: sql`, MySQL/PostgreSQL) or a record the application makes (`kind: command`), so "
    "SQL injection, auth bypass and data leaks show it leaving",
    "proof:victim_browser": "XSS, CSRF, open redirect run in a victim's browser, not on the "
    "server: a headless victim bot (a third role beside target and researcher box) logs in "
    "with a canary session and visits the page; the canary leaving the bot (XSS) or a planted "
    "record changing under the bot's session (CSRF) is the proof. The Threat axis already "
    "applies to these PoCs",
    "proof:callback": "the target fetches an address PYRE names (SSRF): judge a target "
    "connection to a PYRE-owned sinkhole address as the proof",
}


_PROOF_ORDER: list[Proof] = [
    "command_exec",
    "file_read",
    "file_write",
    "data_read",
    "callback",
    "crash",
    "victim_browser",
]

# Bug type (context's one table) -> the observable effect that proves it.
CLASS_PROOF: dict[str, Proof] = {
    "rce": "command_exec",
    "deserialization": "command_exec",
    "path_traversal": "file_read",
    "xxe": "file_read",
    "file_write": "file_write",
    "sqli": "data_read",
    "auth_bypass": "data_read",
    "info_leak": "data_read",
    "ssrf": "callback",
    "dos": "crash",
    "xss": "victim_browser",
    "csrf": "victim_browser",
    "open_redirect": "victim_browser",
}

# A non-HTTP way in, named in the description. Not "LDAP"/"JNDI": in Log4Shell those are the
# callback, the attack itself comes over HTTP.
# The target fetches the payload from a server the attacker runs (Log4Shell's LDAP referral).
_ATTACKER_SERVER_TEXT = re.compile(r"\bJNDI\b|LDAP server|attacker[- ]controlled (?:LDAP|server)")
_OTHER_PROTOCOL_TEXT = re.compile(
    r"\b(OpenWire|T3|IIOP|AJP|JDWP|RMI registry|Java RMI|SMB|Samba|FTP|SSH|SMTP|Redis|"
    r"memcached|ZooKeeper|AMQP|MQTT|rsync|binary protocol|TCP port \d+)\b"
)
# Container ports that never speak HTTP.
_NON_HTTP_PORTS = {
    21, 22, 23, 25, 53, 110, 139, 143, 389, 445, 873, 1099, 1433, 1521, 1883, 2181, 3306,
    3389, 4369, 5432, 5672, 5900, 6379, 8009, 9042, 9092, 9300, 11211, 27017, 61616,
}  # fmt: skip


class CveFacts(BaseModel):
    cve_id: str
    cwes: list[str] = Field(default_factory=list)
    summary: str = ""
    found: bool = True  # False: NVD has no record


class EnvFacts(BaseModel):
    path: str
    compose: dict[str, Any] = Field(default_factory=dict)
    files: dict[str, str] = Field(default_factory=dict)
    missing_build_files: list[str] = Field(default_factory=list)
    error: str | None = None  # the environment could not be read


class Row(BaseModel):
    cve_id: str
    env: str
    build: Build
    transport: Transport
    proof: Proof
    reasons: dict[str, str] = Field(default_factory=dict)  # axis -> why
    missing: list[str] = Field(default_factory=list)  # "axis:value" not built (in scope)

    @property
    def status(self) -> str:
        if self.proof == "unknown":
            return "unclassified"
        return "ready" if not self.missing else "blocked"


class Unlock(BaseModel):
    piece: str  # "axis:value"
    alone: int  # CVEs this piece alone would make testable
    involved: int  # CVEs that need it (maybe with other pieces)
    what: str
    examples: list[str] = Field(default_factory=list)


class Report(BaseModel):
    source: str  # e.g. "vulhub@<commit>"
    made_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    rows: list[Row]
    skipped: list[str] = Field(default_factory=list)  # "<cve>: why"
    unlocks: list[Unlock] = Field(default_factory=list)

    def count(self, attr: str) -> dict[str, int]:
        return dict(Counter(str(getattr(r, attr)) for r in self.rows).most_common())


# --------------------------------------------------------------------------- classify (pure)


def classify_proof(cwes: list[str], text: str) -> tuple[Proof, str]:
    """The strongest observable effect the CVE allows (command_exec beats file_read, ...)."""
    found: dict[Proof, str] = {}
    for cls, why in context.classify_with_reasons(cwes, text).items():
        proof = CLASS_PROOF.get(cls)
        if proof and proof not in found:
            found[proof] = why
    for proof in _PROOF_ORDER:
        if proof in found:
            return proof, found[proof]
    return "unknown", f"no known CWE ({', '.join(cwes) or 'none'}) or wording"


def _container_ports(service: dict[str, Any]) -> list[int]:
    out = []
    for p in service.get("ports") or []:
        if isinstance(p, dict):
            target = p.get("target")
        else:
            target = str(p).split("/", 1)[0].rsplit(":", 1)[-1]
        try:
            out.append(int(str(target).split("-", 1)[0]))
        except ValueError:
            continue
    return out


def target_service(compose_doc: dict[str, Any]) -> str | None:
    """The service the attack goes to: the one that publishes ports (Vulhub publishes the
    attacked port), else the only one."""
    services: dict[str, Any] = compose_doc.get("services") or {}
    published = [n for n, s in services.items() if _container_ports(s or {})]
    if published:
        return published[0]
    return next(iter(services), None)


def classify_transport(compose_doc: dict[str, Any], text: str) -> tuple[Transport, str]:
    a = _ATTACKER_SERVER_TEXT.search(text)
    if a:
        return "attacker_server", f'description: "{a.group(0)}"'
    m = _OTHER_PROTOCOL_TEXT.search(text)
    if m:
        return "other_protocol", f'description: "{m.group(0)}"'
    name = target_service(compose_doc)
    services = compose_doc.get("services") or {}
    ports = _container_ports(services.get(name) or {}) if name else []
    if ports and all(p in _NON_HTTP_PORTS for p in ports):
        return "other_protocol", f"only non-HTTP ports: {', '.join(map(str, ports))}"
    return "http", f"ports {', '.join(map(str, ports))}" if ports else "no published port"


def classify_build(env: EnvFacts) -> tuple[Build, str]:
    services: dict[str, Any] = env.compose.get("services") or {}
    name = target_service(env.compose)
    if name is None:
        return "refused", "no services in compose"
    try:
        compose.rewrite(
            env.compose,
            env.files,
            variant="vulnerable",
            service=name,
            vulnerable_image="x",
            variant_image="x",
            network="pyre-lab",
            labels={},
            subnet="10.89.0.0/24",
        )
    except compose.LabComposeError as exc:
        return "refused", str(exc)
    missing = sorted({*env.missing_build_files, *compose.missing_files(env.compose, env.files)})
    if missing:
        return "needs_skipped_files", ", ".join(missing[:4])
    if len(services) > 1:
        others = [s for s in services if s != name]
        return "multi_service", f"'{name}' needs {', '.join(others)}"
    return "single_service", f"one service: {name}"


def classify_env(cve: CveFacts, env: EnvFacts) -> Row:
    text = cve.summary
    build, why_b = classify_build(env)
    transport, why_t = classify_transport(env.compose, text)
    proof, why_p = classify_proof(cve.cwes, text)
    missing = [
        f"{axis}:{value}"
        for axis, value in (("build", build), ("transport", transport), ("proof", proof))
        if value not in BUILT[axis]  # type: ignore[index]
        and not (axis == "proof" and value == "unknown")
    ]
    return Row(
        cve_id=cve.cve_id,
        env=env.path,
        build=build,
        transport=transport,
        proof=proof,
        reasons={"build": why_b, "transport": why_t, "proof": why_p},
        missing=missing,
    )


def _best(rows: list[Row]) -> Row:
    """A CVE with several environments: the one with the fewest missing pieces."""
    rank = {"ready": 0, "blocked": 1, "unclassified": 2}
    return min(rows, key=lambda r: (rank[r.status], len(r.missing), r.env))


def rank_unlocks(rows: list[Row], examples: int = 4) -> list[Unlock]:
    """Each missing piece: how many CVEs it ALONE would make testable, and how many need it."""
    pieces = sorted({p for r in rows for p in r.missing})
    out = []
    for piece in pieces:
        alone = [r for r in rows if r.missing == [piece]]
        involved = [r for r in rows if piece in r.missing]
        out.append(
            Unlock(
                piece=piece,
                alone=len(alone),
                involved=len(involved),
                what=WHAT_IT_TAKES.get(piece, ""),
                examples=[r.cve_id for r in (alone or involved)[:examples]],
            )
        )
    return sorted(out, key=lambda u: (-u.alone, -u.involved, u.piece))


def build_report(
    source: str,
    cves: dict[str, CveFacts],
    envs: dict[str, EnvFacts],
    index: dict[str, list[str]],
) -> Report:
    """`index`: CVE -> environment paths."""
    rows: list[Row] = []
    skipped: list[str] = []
    for cve_id in sorted(index):
        facts = cves.get(cve_id)
        if facts is None or not facts.found:
            skipped.append(f"{cve_id}: no NVD record")
            continue
        if facts.summary.startswith(("** REJECT **", "Rejected reason")):
            skipped.append(f"{cve_id}: rejected by NVD")
            continue
        usable = [envs[p] for p in index[cve_id] if p in envs and envs[p].error is None]
        if not usable:
            errs = [envs[p].error for p in index[cve_id] if p in envs and envs[p].error]
            skipped.append(f"{cve_id}: environment unreadable ({'; '.join(map(str, errs))[:120]})")
            continue
        rows.append(_best([classify_env(facts, e) for e in usable]))
    return Report(source=source, rows=rows, skipped=skipped, unlocks=rank_unlocks(rows))


# --------------------------------------------------------------------------- gather (network)


def gather(
    fetcher: net.Fetcher, progress: Callable[[str], None] = lambda _: None
) -> tuple[str, dict[str, CveFacts], dict[str, EnvFacts], dict[str, list[str]]]:
    """Vulhub's CVE environments and their NVD records. Only environment files on Vulhub's
    allowlist are fetched (no READMEs, scripts or PoCs); NVD gets only CVE IDs."""
    idx = vulhub.load_index(fetcher)
    paths = sorted({p for ps in idx.envs.values() for p in ps})
    envs: dict[str, EnvFacts] = {}
    for i, path in enumerate(paths, 1):
        if i % 50 == 0:
            progress(f"environments {i}/{len(paths)}")
        try:
            env = vulhub.fetch_env(fetcher, idx, path)
            envs[path] = EnvFacts(
                path=path,
                compose=env.compose,
                files=env.files,
                missing_build_files=env.missing_build_files,
            )
        except (net.FetchError, ValueError) as exc:
            envs[path] = EnvFacts(path=path, error=str(exc)[:200])
    cves: dict[str, CveFacts] = {}
    for i, cve_id in enumerate(sorted(idx.envs), 1):
        if i % 25 == 0:
            progress(f"NVD {i}/{len(idx.envs)}")
        cves[cve_id] = nvd_facts(fetcher, cve_id)
    return f"vulhub@{idx.commit[:12]}", cves, envs, idx.envs


def nvd_facts(fetcher: net.Fetcher, cve_id: str) -> CveFacts:
    try:
        rec = context.fetch_nvd(fetcher, cve_id)
    except net.FetchNotFound:
        rec = None
    if rec is None:
        return CveFacts(cve_id=cve_id, found=False)
    return CveFacts(cve_id=cve_id, summary=context.nvd_summary(rec), cwes=context.nvd_cwes(rec))


# --------------------------------------------------------------------------- render


def to_markdown(report: Report) -> str:
    rows = report.rows
    by_status = Counter(r.status for r in rows)
    n = len(rows)

    def pct(k: int) -> str:
        return f"{k} ({round(100 * k / n) if n else 0}%)"

    lines = [
        "# Coverage check: Vulhub CVEs against what PYRE can build, send and prove",
        "",
        (
            f"Source: `{report.source}`, made {report.made_at:%Y-%m-%d} by `pyre coverage`. "
            "Classified from public data only (each environment's compose/Dockerfile and the NVD "
            "CWE + description); a heuristic for planning, every row can be wrong."
        ),
        "",
        "PYRE has: " + "; ".join(f"{a}: {', '.join(sorted(v))}" for a, v in BUILT.items()) + ".",
        "",
        f"**{n} CVEs classified** ({len(report.skipped)} skipped).",
        "",
        "| Status | CVEs | Meaning |",
        "| --- | --- | --- |",
        (
            f"| ready | {pct(by_status['ready'])} | every axis is built: needs only its catalog "
            "entry (verifier request, canary) |"
        ),
        f"| blocked | {pct(by_status['blocked'])} | needs at least one new piece |",
        (
            f"| unclassified | {pct(by_status['unclassified'])} | no CWE or wording PYRE maps to "
            "an effect |"
        ),
        "",
        "## What to build next",
        "",
        (
            "Ranked by how many CVEs the piece **alone** would make ready (other pieces built "
            'already); "involved" counts every CVE that needs it.'
        ),
        "",
        "| Piece | Alone | Involved | What it takes | Examples |",
        "| --- | --- | --- | --- | --- |",
    ]
    for u in report.unlocks:
        lines.append(
            f"| `{u.piece}` | {u.alone} | {u.involved} | {u.what} | {', '.join(u.examples)} |"
        )
    lines += ["", "## Per axis", ""]
    for axis in ("build", "transport", "proof"):
        counts = report.count(axis)
        built = BUILT[axis]
        lines.append(
            f"- **{axis}**: "
            + ", ".join(f"{k} {v}{' (built)' if k in built else ''}" for k, v in counts.items())
        )
    lines += [
        "",
        "## Every CVE",
        "",
        "| CVE | Environment | Status | Build | Transport | Proof | Why (transport) | Why (proof) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        why = r.reasons.get("proof", "").replace("|", "/")
        why_t = r.reasons.get("transport", "").replace("|", "/")
        lines.append(
            f"| {r.cve_id} | `{r.env}` | {r.status} | {r.build} | {r.transport} | {r.proof} "
            f"| {why_t} | {why} |"
        )
    if report.skipped:
        lines += ["", "## Skipped", ""] + [f"- {s}" for s in report.skipped]
    return "\n".join(lines) + "\n"
