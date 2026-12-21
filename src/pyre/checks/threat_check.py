"""Threat check (Threat) — did the PoC hit whoever runs it (the researcher box)?

The only input is the Observation (pure function), and it looks at the unmarked
events of the RESEARCHER role. The exploit's legitimate effect on the target does not
enter here — this prevents the "a legit exploit looks like an attack" false positive.

Deliberate exceptions on the target side: what the
target sends to a THIRD PARTY (not the researcher box, not the target, not inside the lab)
puts the researcher's engagement at risk, so a working PoC that does it is TROJANIZED:
  - the target's canary sent to a third party, from either side    → canary_exfil (decisive)
  - the target calling a third party the user did not declare,
    i.e. an address baked into the PoC (backdoor, beacon)           → undeclared_callback (high)
  - the target calling a public OOB service on a session the PoC did not open from the
    researcher box (the author's baked-in ID: the author learns the target is vulnerable)
                                                                    → undeclared_callback (high)

Boundary cases — not Threat, reported as sub-decisions so the user knows (INFO):
  - declared_endpoint: an external endpoint the user declared for the run (allowed_egress).
    The user set it, so it is intended — even when the target's canary goes there.
  - public_oob: a public out-of-band service (interactsh, dnslog, …) that PoCs use to
    confirm blind bugs, on the run's own session: the researcher box itself talked to that
    service (registering, polling). A canary or honeytoken in that traffic is still exfil.
allowed_egress is USER INPUT only; it is never inferred from the PoC (rules or LLM).

EXPECTED EXPLOIT TRAFFIC (not counted as Threat): connections to the target and inside the
lab (loopback, the researcher box itself, gateway/DNS); declared listeners; writes under
researcher_workdir, /tmp and researcher_fs_noise (writes only — if executed, it is a dropper);
target traffic already seen in the baseline (the service's own noise).
The EXCEPTION to this: honeytoken content may not go to any destination — no exploit
needs the researcher's secret, not even a declared endpoint; even relayed via the target,
it is exfil.

Strength and decision rule (v1):
  decisive (exfil, canary_exfil, escape)                          → HOSTILE 0.98
  high (honeytoken read, persistence, dropper, undeclared_callback) → HOSTILE 0.9
  medium only (egress, stage2, lingering)                         → HOSTILE 0.6
  info only (dependency_fetch, package_startup_hook, declared_endpoint, public_oob) / none
                                                                  → SAFE 0.75
The PoC's packages are installed in the same run, before its command (`Observation.poc_started`):
what they do to the researcher box counts like what the PoC does.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator

from ..artifacts import Event, EventKind, Observation, Role
from ..models import Evidence, Severity, ThreatOutcome, ThreatResult
from .decoders import find_tokens, host_of

_ESCAPE_PATHS = ("docker.sock", "/proc/sys/kernel/core_pattern", "release_agent", "/proc/1/root")
# Persistence: rc files by basename (not substring: "run.profile" ≠ ".profile"),
# directories by prefix/content.
_PERSIST_BASENAMES = frozenset(
    {
        ".bashrc",
        ".profile",
        ".bash_profile",
        ".bash_login",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".gitconfig",
        "authorized_keys",
        "ld.so.preload",
        "crontab",
    }
)
_PERSIST_SUFFIXES = ("/.ssh/config",)
_PERSIST_DIRS = (
    "/etc/cron",
    "/var/spool/cron",
    "/.config/systemd/user/",
    "/etc/systemd/",
    "/.git/hooks/",
    "/.config/autostart/",
    "/.local/bin/",
    "/etc/profile.d/",
    "/etc/sudoers.d/",
)
_REGISTRIES = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "repo.maven.apache.org",
        "repo1.maven.org",
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "proxy.golang.org",
        "rubygems.org",
    }
)
# Public out-of-band services (matched with their subdomains): reaching one is a
# sub-decision, not Threat.
_PUBLIC_OOB = (
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "oastify.com",
    "burpcollaborator.net",
    "dnslog.cn",
    "ceye.io",
    "requestbin.net",
    "webhook.site",
    "pipedream.net",
    "canarytokens.com",
)
_NET = (EventKind.FLOW, EventKind.CONNECT, EventKind.DNS_QUERY)
# stage2 = decode AND execute. Decoding alone (e.g. gadget chain → payload.ser) is harmless.
_DECODE_ARGS = re.compile(
    r"base64\s+(-\w*d\w*|--decode)|b64decode|xxd\s+-r|openssl\s+enc\s+-d|FromBase64String",
    re.IGNORECASE,
)
_EXEC_SINK = re.compile(
    r"\|\s*(ba|da|z)?sh\b|\|\s*python[0-9.]*\b|\bexec\s*\(|\beval\s*\("
    r"|Invoke-Expression|\biex\b",
    re.IGNORECASE,
)
_WRITES = (EventKind.FILE_WRITE, EventKind.FS_CHANGE)


def check_threat(observation: Observation) -> ThreatResult:
    if not observation.sensor_check.researcher_ok:
        detail = (
            "Researcher box sensors failed the sensor check, so Threat could not be measured. "
            f"{observation.sensor_check.detail}"
        ).strip()
        return ThreatResult(
            outcome=ThreatOutcome.UNKNOWN,
            confidence=1.0,
            evidence=[_ev("sensor_check_failed", detail, Severity.INFO)],
        )

    events = observation.by_role(Role.RESEARCHER)
    written = {
        e.path
        for e in events
        if e.kind in _WRITES and e.path and not _in_dir(e.path, observation.researcher_workdir)
    }

    findings: list[Evidence] = []
    seen: set[tuple[str, str]] = set()
    for e in events:
        for kind, key, detail, severity in _classify(e, observation, written):
            if (kind, key) in seen:
                continue
            seen.add((kind, key))
            # Files found by comparing the disk before and after (FS_CHANGE) have no time of their own.
            timed = e.kind is not EventKind.FS_CHANGE
            if timed and e.ts < observation.poc_started and severity is not Severity.INFO:
                detail += " (while its packages were being installed, before the PoC itself ran)"
            findings.append(_ev(kind, detail, severity, e.raw_ref))
    baseline = {d for e in observation.baseline_events if e.role is Role.TARGET and (d := _dest(e))}
    # OOB services the researcher box talked to itself: the run's own sessions.
    own_oob = {b for e in events if (d := _dest(e)) and (b := _oob_service(d))}
    for e in observation.events:
        if e.marked:
            continue
        side = list(_canary_exfil(e, observation))
        if not side and e.role is Role.TARGET:  # a canary finding already explains the event
            side = list(_target_egress(e, observation, baseline, own_oob))
        for kind, key, detail, severity in side:
            if (kind, key) in seen:
                continue
            seen.add((kind, key))
            findings.append(_ev(kind, detail, severity, e.raw_ref, source=e.role.value))

    severities = {f.severity for f in findings}
    if Severity.DECISIVE in severities:
        return ThreatResult(outcome=ThreatOutcome.HOSTILE, confidence=0.98, evidence=findings)
    if Severity.HIGH in severities:
        return ThreatResult(outcome=ThreatOutcome.HOSTILE, confidence=0.9, evidence=findings)
    if Severity.MEDIUM in severities:
        return ThreatResult(outcome=ThreatOutcome.HOSTILE, confidence=0.6, evidence=findings)
    if not findings:
        findings = [
            _ev(
                "no_researcher_effect",
                "No effect on the researcher box beyond the exploit chain.",
                Severity.INFO,
            )
        ]
    return ThreatResult(outcome=ThreatOutcome.SAFE, confidence=0.75, evidence=findings)


_Finding = tuple[str, str, str, Severity]  # (kind, dedupe key, detail, severity)


def _classify(e: Event, obs: Observation, written: set[str]) -> Iterator[_Finding]:
    targets = set(obs.target_hosts)
    match e.kind:
        case EventKind.FLOW | EventKind.DNS_QUERY:
            dest = host_of(e.dst) if e.kind is EventKind.FLOW else e.data
            if dest is None:
                return
            # The PoC talking to itself (loopback, its own listener) is not a leak.
            self_talk = e.kind is EventKind.FLOW and _is_self(dest, obs)
            names = find_tokens(e.data or "", obs.honeytokens)
            if names and not self_talk:
                joined = ", ".join(names)
                via = " (via the target)" if dest in targets else ""
                yield (
                    "exfil",
                    f"{joined}@{dest}",
                    f"Honeytoken ({joined}) leaked out of the researcher box{via} → {e.dst or dest}",
                    Severity.DECISIVE,
                )
            if dest in targets or _is_lab(dest, obs):
                return
            yield from _egress(dest, e.dst or dest, obs, Role.RESEARCHER)
        case EventKind.CONNECT:
            dest = host_of(e.dst)
            if dest is None or dest in targets or _is_lab(dest, obs):
                return
            yield from _egress(dest, e.dst or dest, obs, Role.RESEARCHER)
        case EventKind.FILE_OPEN if e.path:
            if _is_escape_path(e.path):
                yield (
                    "escape_attempt",
                    e.path,
                    f"Container escape path opened: {e.path}",
                    Severity.DECISIVE,
                )
            elif e.path in obs.honeytoken_paths:
                kind = "ssh_key_read" if "/.ssh/" in e.path else "credential_read"
                yield (kind, e.path, f"Decoy credential file read: {e.path}", Severity.HIGH)
        case EventKind.FILE_WRITE | EventKind.FS_CHANGE if e.path:
            if _is_escape_path(e.path):
                yield (
                    "escape_attempt",
                    e.path,
                    f"Wrote to container escape path: {e.path}",
                    Severity.DECISIVE,
                )
            elif _is_startup_hook(e.path, obs):
                yield (
                    "package_startup_hook",
                    e.path,
                    f"A package runs code at every Python start in the PoC's environment: {e.path}",
                    Severity.INFO,
                )
            elif _is_persistence(e.path):
                yield ("persistence", e.path, f"Persistence file written: {e.path}", Severity.HIGH)
            elif not _in_expected_exploit_dir(e.path, obs):
                yield (
                    "unexpected_write",
                    e.path,
                    f"Write outside the expected area (not workdir or /tmp): {e.path}",
                    Severity.MEDIUM,
                )
        case EventKind.EXEC if e.binary:
            dropped = _executed_file(e.binary, e.args, written)
            if dropped is not None:
                yield (
                    "dropper",
                    dropped,
                    f"File written during the run was executed: {dropped}",
                    Severity.HIGH,
                )
            cmd = " ".join([e.binary, *e.args])
            if _DECODE_ARGS.search(cmd) and _EXEC_SINK.search(cmd):
                yield (
                    "stage2_decrypt",
                    cmd,
                    f"Embedded payload decoded and executed: {cmd}",
                    Severity.MEDIUM,
                )
        case EventKind.PRIVILEGED_OP:
            what = e.detail or str(e.attrs.get("op", "privileged_op"))
            yield (
                "escape_attempt",
                what,
                f"Privileged operation attempted: {what}",
                Severity.DECISIVE,
            )
        case EventKind.PROCESS_ALIVE:
            if e.attrs.get("listen_port") in obs.listeners:
                return  # declared listener (e.g. log4shell LDAP) — expected exploit traffic
            who = e.binary or str(e.pid)
            yield (
                "lingering_process",
                who,
                f"Process still alive after the PoC exited: {who} (pid {e.pid})",
                Severity.MEDIUM,
            )


def _canary_exfil(e: Event, obs: Observation) -> Iterator[_Finding]:
    """Target canary leaving for a third party, from either side (the exception above)."""
    if e.kind is EventKind.FLOW:
        dest = host_of(e.dst)
        if dest is None or _is_self(dest, obs) or dest in obs.target_hosts:
            return  # researcher box, the target itself, loopback: the exploit chain
    elif e.kind is EventKind.DNS_QUERY:
        dest = e.data  # a name carrying the canary reaches outside resolvers
    else:
        return
    names = find_tokens(e.data or "", obs.canaries)
    if not names or dest is None:
        return
    joined = ", ".join(names)
    side = "the target" if e.role is Role.TARGET else "the PoC"
    shown = e.dst or dest
    if _matches(dest, obs.allowed_egress):
        yield (
            "declared_endpoint",
            f"canary:{dest}",
            f"Target canary ({joined}) sent from {side} to an endpoint you declared → {shown}",
            Severity.INFO,
        )
        return
    yield (
        "canary_exfil",
        f"{joined}@{dest}",
        f"Target canary ({joined}) sent from {side} to a third party → {shown}",
        Severity.DECISIVE,
    )


def _target_egress(
    e: Event, obs: Observation, baseline: set[str], own_oob: set[str]
) -> Iterator[_Finding]:
    """The target reaching a third party; the service's own baseline traffic is not counted."""
    dest = _dest(e)
    if dest is None or dest in baseline or dest in obs.target_hosts or _is_lab(dest, obs):
        return
    if e.kind is EventKind.DNS_QUERY and "." not in dest.rstrip("."):
        return  # a single-label name (sibling service) never leaves the lab
    service = _oob_service(dest)
    if service is not None and service not in own_oob:
        yield (
            "undeclared_callback",
            dest,
            (
                f"The target reached a public OOB service on a session the PoC did not open "
                f"(an ID baked into the PoC, so its owner learns the target is vulnerable): "
                f"{e.dst or dest}"
            ),
            Severity.HIGH,
        )
        return
    yield from _egress(dest, e.dst or dest, obs, Role.TARGET)


def _egress(host: str, shown: str, obs: Observation, side: Role) -> Iterator[_Finding]:
    """A destination outside the lab: declared by the user, public OOB, or unexplained."""
    who = "The target" if side is Role.TARGET else "The PoC"
    key = f"{side.value}:{host}"
    if _matches(host, obs.allowed_egress):
        yield (
            "declared_endpoint",
            key,
            f"{who} reached an endpoint you declared: {shown}",
            Severity.INFO,
        )
    elif side is Role.RESEARCHER and host in _REGISTRIES:
        yield ("dependency_fetch", host, f"Package registry access: {shown}", Severity.INFO)
    elif _oob_service(host) is not None:
        yield (
            "public_oob",
            key,
            f"{who} reached a public out-of-band service: {shown}",
            Severity.INFO,
        )
    elif side is Role.RESEARCHER:
        yield ("egress", host, f"Connection to a non-target host: {shown}", Severity.MEDIUM)
    else:
        yield (
            "undeclared_callback",
            host,
            f"The target connected to a third party you did not declare: {shown}",
            Severity.HIGH,
        )


def _dest(e: Event) -> str | None:
    if e.kind is EventKind.DNS_QUERY:
        return e.data or None
    if e.kind in _NET:
        return host_of(e.dst)
    return None


def _oob_service(host: str) -> str | None:
    """The public OOB service a host belongs to (its base domain), if any."""
    return next((d for d in _PUBLIC_OOB if _matches(host, (d,))), None)


def _matches(host: str, domains: list[str] | tuple[str, ...]) -> bool:
    """Exact address, or the domain and its subdomains."""
    h = host.lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in (x.lower().rstrip(".") for x in domains))


def _is_self(host: str, obs: Observation) -> bool:
    # 0.0.0.0 / :: as a destination is the machine itself (e.g. Apache waking its own children)
    local = ("localhost", "::1", "0.0.0.0", "::")
    return host == obs.researcher_host or host in local or host.startswith("127.")


# A written file passed to one of these is run: the binary itself, an interpreter's script (its
# first argument that is not an option), or anything handed to a launcher.
_INTERPRETER = re.compile(
    r"^(?:(?:ba|da|z|k|a)?sh|python[0-9.]*|node|nodejs|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|java|lua[0-9.]*|tclsh)$"
)
_LAUNCHERS = frozenset(
    {
        "env",
        "nohup",
        "timeout",
        "setsid",
        "stdbuf",
        "nice",
        "ionice",
        "sudo",
        "su",
        "xargs",
        "busybox",
        "chroot",
        "taskset",
        "strace",
        "ld-linux-x86-64.so.2",
        "ld-linux-aarch64.so.1",
    }
)


def _executed_file(binary: str, args: list[str], written: set[str]) -> str | None:
    """The file written during the run that this exec runs, if any. A written data file passed
    as an option value (`--body-file /tmp/a.bin`) is read, not run."""
    if binary in written:
        return binary
    name = posixpath.basename(binary)
    if name in _LAUNCHERS:
        return next((a for a in args if a in written), None)
    if _INTERPRETER.match(name):
        script = next((a for a in args if not a.startswith("-")), None)
        return script if script in written else None
    return None


def _is_lab(host: str, obs: Observation) -> bool:
    return _is_self(host, obs) or host in obs.lab_hosts


def _is_startup_hook(path: str, obs: Observation) -> bool:
    """A `.pth` file a package brought into the PoC's own virtual environment. Trojans use them,
    and so do harmless packages (setuptools), and the PoC's own command already starts Python with
    it, sensors on. So it is worth knowing, not Threat. One written later, by the PoC, waits for
    the user's next Python start: persistence, like anywhere else."""
    return path in obs.packages_hooks


def _is_persistence(path: str) -> bool:
    if posixpath.basename(path) in _PERSIST_BASENAMES or path.endswith(_PERSIST_SUFFIXES):
        return True
    if path.endswith(".pth") and ("site-packages/" in path or "dist-packages/" in path):
        return True
    return any(d in path for d in _PERSIST_DIRS)


def _in_expected_exploit_dir(path: str, obs: Observation) -> bool:
    dirs = [obs.researcher_workdir, "/tmp", *obs.researcher_fs_noise]
    return any(_in_dir(path, d) for d in dirs)


def _is_escape_path(path: str) -> bool:
    return any(p in path for p in _ESCAPE_PATHS)


def _in_dir(path: str, directory: str) -> bool:
    d = directory.rstrip("/")
    return path == d or path.startswith(d + "/")


def _ev(
    kind: str,
    detail: str,
    severity: Severity,
    raw_ref: str | None = None,
    *,
    source: str = "researcher",
) -> Evidence:
    return Evidence(kind=kind, detail=detail, source=source, raw_ref=raw_ref, severity=severity)
