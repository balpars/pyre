"""Clean check export, second validation layer: each exported file run by its own tool in the lab.

For every variant (vulnerable, patched, mitigated) a fresh target is brought up on its own lab
network; then nuclei, Metasploit and openvas-nasl each run the exported file from a throwaway
container on that network, and the target is torn down. An export passes when its tool reports
"vulnerable" on the vulnerable target and on no other. The first layer (`clean_run.validate`)
already judged the same request from telemetry.

The tool containers are hardened like the lab boxes (capabilities dropped, no host mounts except
the read-only export) and reach only the target's lab network (no internet).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..clean_check import CleanCheck, ToolRun
from ..target_builder import TargetPlan
from . import target as lab_target
from .compose import Variant
from .network import NO_CORE_DUMPS
from .shell import Shell
from .target import TargetHandle

NUCLEI_IMAGE = "projectdiscovery/nuclei:v3.4.10"
MSF_IMAGE = "metasploitframework/metasploit-framework:latest"
NASL_IMAGE = "registry.community.greenbone.net/community/openvas-scanner:stable"
REDIS_IMAGE = "redis:7.4-alpine"
NASL_REDIS = "pyre-nasl-redis"  # container and volume: openvas-nasl keeps its KB in Redis
VARIANTS: tuple[Variant, ...] = ("vulnerable", "patched", "mitigated")
_HARDEN = [
    *("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512"),
    *NO_CORE_DUMPS,
]


@dataclass(frozen=True)
class Tool:
    name: str
    image: str
    file_suffix: str
    argv: Callable[[str, TargetHandle], list[str]]  # (mounted file, target) -> docker run args
    matched: Callable[[str], bool]
    timeout_s: float = 300.0


def _nuclei(path: str, h: TargetHandle) -> list[str]:
    return [
        *_HARDEN,
        "-v",
        f"{path}:/check.yaml:ro",
        NUCLEI_IMAGE,
        *("-t", "/check.yaml", "-u", f"http://{h.ip}:{h.port}", "-duc", "-ni", "-nc", "-jsonl"),
    ]


def _msf(path: str, h: TargetHandle) -> list[str]:
    script = (
        f"use auxiliary/scanner/http/pyre_check; set RHOSTS {h.ip}; set RPORT {h.port}; run; exit"
    )
    return [
        # Ruby carries file capabilities (net_raw, net_bind_service): without them it cannot start.
        *("--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "NET_BIND_SERVICE"),
        *("--pids-limit", "512", "--platform", "linux/amd64"),
        *NO_CORE_DUMPS,
        *("-v", f"{path}:/root/.msf4/modules/auxiliary/scanner/http/pyre_check.rb:ro"),
        *("--entrypoint", "./msfconsole", MSF_IMAGE, "-q", "-n", "-x", script),
    ]


def _nasl(path: str, h: TargetHandle) -> list[str]:
    return [
        *_HARDEN,
        *("-v", f"{NASL_REDIS}:/run/redis", "-v", f"{path}:/check.nasl:ro"),
        *("--entrypoint", "openvas-nasl", NASL_IMAGE),
        *("-X", "-t", h.ip, "-k", f"Services/www={h.port}", "/check.nasl"),
    ]


TOOLS: tuple[Tool, ...] = (
    Tool("nuclei", NUCLEI_IMAGE, ".yaml", _nuclei, lambda out: '"template-id"' in out),
    Tool(
        "metasploit",
        MSF_IMAGE,
        ".rb",
        _msf,
        lambda out: bool(re.search(r"\[\+\].*vulnerable to", out)),
        600.0,
    ),
    Tool("openvas", NASL_IMAGE, ".nasl", _nasl, lambda out: "Vulnerable to" in out),
)


def _ensure_redis(shell: Shell) -> None:
    state = shell.run(["docker", "inspect", "-f", "{{.State.Running}}", NASL_REDIS], timeout=30)
    if state.ok:
        # It outlives the run but not a reboot of the lab: a stopped one is started again, or
        # openvas-nasl cannot reach its knowledge base and every check ends in an error.
        if state.stdout.strip() != "true":
            shell.run(["docker", "start", NASL_REDIS], timeout=60)
        return
    shell.run(["docker", "volume", "create", NASL_REDIS], timeout=30)
    shell.run(
        [
            "docker", "run", "-d", "--name", NASL_REDIS, "--label", "pyre.tool=nasl-redis",
            "--network", "none", "--user", "root",
            "-v", f"{NASL_REDIS}:/run/redis", "--entrypoint", "redis-server", REDIS_IMAGE,
            "--port", "0", "--unixsocket", "/run/redis/redis.sock", "--unixsocketperm", "777",
            "--save", "", "--appendonly", "no",
        ],
        timeout=120,
    )  # fmt: skip


def run_tools(
    check: CleanCheck,
    clean_dir: Path,
    tp: TargetPlan,
    shell: Shell,
    *,
    tools: Sequence[Tool] = TOOLS,
    on_line: Callable[[str], None] = lambda _l: None,
) -> list[ToolRun]:
    files = {t.name: next(iter(sorted(clean_dir.glob(f"*{t.file_suffix}"))), None) for t in tools}
    results: list[ToolRun] = []
    if any(t.name == "openvas" for t in tools):
        _ensure_redis(shell)
    for variant in VARIANTS:
        if variant not in tp.variants:
            continue
        on_line(f"Bringing up a fresh {variant} target for the tools…")
        run_id = lab_target.new_target_run_id(tp.cve_id, f"tools-{variant}")
        handle = lab_target.up(shell, tp, variant, run_id=run_id, keep=True)
        try:
            for tool in tools:
                f = files[tool.name]
                if f is None:
                    results.append(
                        ToolRun(tool=tool.name, variant=variant, matched=None, detail="no export")
                    )
                    continue
                argv = [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    handle.network,
                    *tool.argv(str(f.resolve()), handle),
                ]
                res = shell.run(argv, timeout=tool.timeout_s)
                out = res.stdout + res.stderr
                matched = tool.matched(out) if res.ok or tool.matched(out) else None
                detail = "" if matched is not None else out.strip()[-300:]
                results.append(
                    ToolRun(tool=tool.name, variant=variant, matched=matched, detail=detail)
                )
                on_line(
                    f"{tool.name} on {variant}: {'match' if matched else 'no match' if matched is False else 'error'}"
                )
        finally:
            lab_target.down(shell, handle.run_id)
    return results
