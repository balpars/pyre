"""PoC run manifest (`pyre-poc.yaml`): schema, validation, rule-based inference.

User rule (2026-11-15): if the rules give the same and COMPLETE result every
time, no LLM is used; otherwise it falls back to the LLM (manifest_llm.py).
"Stable" criterion: entrypoint, interpreter, at least one target argument and
all dependencies must be resolved unambiguously.

Security: PoC files are UNTRUSTED data. None of them is executed (they are only
read; Python files are parsed with `ast`). Rules or LLM, every resulting
manifest goes through `validate()`: no shell metacharacters in arguments, only
allowed placeholders, entrypoint in the inventory, package names match the pattern.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from .lab.quarantine import Inventory

PLACEHOLDERS = ("{TARGET_URL}", "{TARGET_HOST}", "{TARGET_PORT}", "{LHOST}", "{LPORT}")
TARGET_PLACEHOLDERS = ("{TARGET_URL}", "{TARGET_HOST}")
Interpreter = Literal["python3", "bash", "sh", "ruby", "node", "go-run", "java-jar", "perl"]

_SHELL_META = re.compile(r"[;&|`$<>\\\n\r(){}]")
_PLACEHOLDER = re.compile(r"\{[A-Z_]+\}")
_PKG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$")
_SPEC = re.compile(r"^[<>=!~]{0,2}[0-9A-Za-z.*+,<>=!~ -]{0,60}$")

# Option name → placeholder (argparse/README).
_OPT_MAP: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^-{1,2}(url|target[-_]?url|uri|u)$", re.IGNORECASE), "{TARGET_URL}"),
    (
        re.compile(r"^-{1,2}(lhost|listen[-_]?host|callback[-_]?host|attacker)$", re.IGNORECASE),
        "{LHOST}",
    ),
    (re.compile(r"^-{1,2}(lport|listen[-_]?port|callback[-_]?port)$", re.IGNORECASE), "{LPORT}"),
    (re.compile(r"^-{1,2}(host|target|rhost|ip|t|h|H)$"), "{TARGET_HOST}"),
    (re.compile(r"^-{1,2}(port|rport|p)$", re.IGNORECASE), "{TARGET_PORT}"),
]
_POS_MAP: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(url|target[-_]?url|uri)$", re.IGNORECASE), "{TARGET_URL}"),
    (re.compile(r"^(lhost|listen[-_]?host|attacker[-_]?ip)$", re.IGNORECASE), "{LHOST}"),
    (re.compile(r"^(lport|listen[-_]?port)$", re.IGNORECASE), "{LPORT}"),
    (re.compile(r"^(host|target|rhost|ip|target[-_]?ip)$", re.IGNORECASE), "{TARGET_HOST}"),
    (re.compile(r"^(port|rport|target[-_]?port)$", re.IGNORECASE), "{TARGET_PORT}"),
]
# import name → PyPI name (if the names are the same, being in the list is enough).
_IMPORT_PKG = {
    "requests": "requests",
    "urllib3": "urllib3",
    "httpx": "httpx",
    "bs4": "beautifulsoup4",
    "yaml": "pyyaml",
    "Crypto": "pycryptodome",
    "OpenSSL": "pyopenssl",
    "pwn": "pwntools",
    "colorama": "colorama",
    "termcolor": "termcolor",
    "rich": "rich",
    "tqdm": "tqdm",
    "click": "click",
    "paramiko": "paramiko",
    "ldap3": "ldap3",
    "impacket": "impacket",
    "lxml": "lxml",
    "aiohttp": "aiohttp",
    "jwt": "pyjwt",
    "dns": "dnspython",
}
_EXT_INTERP: dict[str, Interpreter] = {
    ".py": "python3",
    ".sh": "bash",
    ".rb": "ruby",
    ".js": "node",
    ".go": "go-run",
    ".jar": "java-jar",
    ".pl": "perl",
}
_PREFERRED_NAME = re.compile(r"(exploit|poc|cve|main|run|check|scan)", re.IGNORECASE)


class Dependency(BaseModel):
    ecosystem: Literal["pip", "gem", "npm", "go"]
    name: str
    spec: str = ""


class PocManifest(BaseModel):
    cve: str
    language: str
    interpreter: Interpreter
    entrypoint: str
    args: list[str] = Field(default_factory=list)
    dependencies: list[Dependency] = Field(default_factory=list)
    listeners: list[int] = Field(default_factory=list)
    timeout_s: int = 120
    capabilities: list[Literal["NET_BIND_SERVICE"]] = Field(default_factory=list)
    allowed_egress: list[str] = Field(default_factory=list)  # user-declared only, never inferred


class Inference(BaseModel):
    status: Literal["stable", "needs_llm", "manual"]
    source: Literal["rules", "llm", "none"] = "rules"
    manifest: PocManifest | None = None
    reasons: list[str] = Field(default_factory=list)  # why it is not stable


def validate(m: PocManifest, inv: Inventory) -> list[str]:
    """Is the manifest safe and consistent? Returns: problems (valid if empty)."""
    problems: list[str] = []
    ep = PurePosixPath(m.entrypoint)
    if ep.is_absolute() or ".." in ep.parts or m.entrypoint not in {f.path for f in inv.files}:
        problems.append(f"entrypoint not in the inventory or invalid: {m.entrypoint!r}")
    for a in m.args:
        stripped = _PLACEHOLDER.sub("", a)
        bad = [p for p in _PLACEHOLDER.findall(a) if p not in PLACEHOLDERS]
        if bad:
            problems.append(f"placeholder not allowed: {bad}")
        if _SHELL_META.search(stripped) or len(a) > 200:
            problems.append(f"disallowed character in argument: {a!r}")
    for d in m.dependencies:
        if not _PKG.match(d.name) or not _SPEC.match(d.spec):
            problems.append(f"invalid dependency: {d.name!r} {d.spec!r}")
    if not any(any(t in a for t in TARGET_PLACEHOLDERS) for a in m.args):
        problems.append("no target in the arguments ({TARGET_URL} or {TARGET_HOST})")
    if any(not 1 <= p <= 65535 for p in m.listeners):
        problems.append("invalid listener port")
    if not 1 <= m.timeout_s <= 900:
        problems.append("timeout must be 1-900 s")
    return problems


# -------------------------------------------------------------------- rules


def infer_rules(cve: str, root: Path, inv: Inventory) -> Inference:
    reasons: list[str] = []
    ep = _entrypoint(inv, reasons)
    if ep is None:
        return Inference(status="needs_llm", reasons=reasons)
    interp = _interpreter(ep, inv)
    if interp is None:
        return Inference(status="needs_llm", reasons=[*reasons, f"interpreter unclear: {ep}"])
    text = (root / ep).read_text(encoding="utf-8", errors="replace")
    usage = _usage_for(ep, inv.usage_lines)

    if interp == "python3":
        args = _python_args(text, usage, reasons)
        deps = _python_deps(root, inv, text, reasons)
    elif interp in ("bash", "sh"):
        args = _positional_from_usage(_shell_argc(text), usage, ep, reasons)
        deps = []
    else:
        reasons.append(f"no rules for {interp} (only python and shell)")
        return Inference(status="needs_llm", reasons=reasons)

    if args is None:
        return Inference(status="needs_llm", reasons=reasons)
    m = PocManifest(
        cve=cve,
        language=_language(interp),
        interpreter=interp,
        entrypoint=ep,
        args=args,
        dependencies=deps,
    )
    problems = validate(m, inv)
    if problems or reasons:
        return Inference(status="needs_llm", manifest=m, reasons=[*reasons, *problems])
    return Inference(status="stable", manifest=m)


def _entrypoint(inv: Inventory, reasons: list[str]) -> str | None:
    scripts = [f for f in inv.files if PurePosixPath(f.path).suffix in _EXT_INTERP or f.shebang]
    if not scripts:
        reasons.append("no runnable script")
        return None
    for line in inv.usage_lines:  # which file does the README run?
        named = [f.path for f in scripts if re.search(rf"(^|[\s/]){re.escape(f.path)}(\s|$)", line)]
        if len(named) == 1:
            return named[0]
    top = [f for f in scripts if "/" not in f.path]
    pool = top or scripts
    if len(pool) == 1:
        return pool[0].path
    preferred = [f.path for f in pool if _PREFERRED_NAME.search(PurePosixPath(f.path).stem)]
    if len(preferred) == 1:
        return preferred[0]
    reasons.append(f"several candidate entrypoints: {', '.join(f.path for f in pool[:6])}")
    return None


def _interpreter(ep: str, inv: Inventory) -> Interpreter | None:
    by_ext = _EXT_INTERP.get(PurePosixPath(ep).suffix)
    if by_ext:
        return by_ext
    shebang = next((f.shebang for f in inv.files if f.path == ep), None) or ""
    for word, interp in (
        ("python", "python3"),
        ("bash", "bash"),
        ("sh", "sh"),
        ("ruby", "ruby"),
        ("node", "node"),
        ("perl", "perl"),
    ):
        if re.search(rf"\b{word}\d*\b", shebang):
            return interp  # type: ignore[return-value]
    return None


def _language(interp: Interpreter) -> str:
    return {
        "python3": "python",
        "bash": "shell",
        "sh": "shell",
        "go-run": "go",
        "java-jar": "java",
    }.get(interp, interp)


def _usage_for(ep: str, lines: list[str]) -> list[str] | None:
    name = PurePosixPath(ep).name
    for line in lines:
        toks = line.split()
        for i, t in enumerate(toks):
            if PurePosixPath(t).name == name:
                return toks[i + 1 :]
    return None


def _token_placeholder(tok: str) -> str | None:
    t = tok.strip("<>[]\"'")
    if re.match(r"^https?://", t, re.IGNORECASE):
        return "{TARGET_URL}"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", t):
        return "{TARGET_HOST}"
    for pat, ph in _POS_MAP:
        if pat.match(t):
            return ph
    return None


def _python_args(text: str, usage: list[str] | None, reasons: list[str]) -> list[str] | None:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        reasons.append(f"could not parse Python: {exc.msg}")
        return None
    opts: list[tuple[list[str], bool]] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
        ):
            names = [
                a.value
                for a in node.args
                if isinstance(a, ast.Constant) and isinstance(a.value, str)
            ]
            required = any(
                k.arg == "required" and isinstance(k.value, ast.Constant) and k.value.value is True
                for k in node.keywords
            )
            if names:
                opts.append((names, required or not names[0].startswith("-")))
    if opts:
        return _argparse_template(opts, reasons)
    argc = max(
        (
            n.slice.value
            for n in ast.walk(tree)
            if isinstance(n, ast.Subscript)
            and isinstance(n.value, ast.Attribute)
            and n.value.attr == "argv"
            and isinstance(n.slice, ast.Constant)
            and isinstance(n.slice.value, int)
        ),
        default=0,
    )
    return _positional_from_usage(argc, usage, "", reasons)


def _argparse_template(opts: list[tuple[list[str], bool]], reasons: list[str]) -> list[str] | None:
    args: list[str] = []
    used: set[str] = set()
    for names, required in opts:
        ph = None
        for n in names:
            pats = _OPT_MAP if n.startswith("-") else _POS_MAP
            ph = next((p for pat, p in pats if pat.match(n)), None)
            if ph:
                break
        if ph and ph not in used:
            used.add(ph)
            flag = next((n for n in names if n.startswith("--")), names[0])
            args += [ph] if not flag.startswith("-") else [flag, ph]
        elif required:
            reasons.append(f"unknown meaning of required argument: {'/'.join(names)}")
    return args


def _shell_argc(text: str) -> int:
    nums = [int(n) for n in re.findall(r"\$\{?([1-9])\}?", text)]
    return max(nums, default=0)


def _positional_from_usage(
    argc: int, usage: list[str] | None, ep: str, reasons: list[str]
) -> list[str] | None:
    if argc == 0:
        reasons.append("script reads no arguments, or the way it reads them is not recognized")
        return None
    if not usage:
        reasons.append(f"{argc} positional argument(s) but no usage line in the README")
        return None
    toks = [t for t in usage if not t.startswith("-")][:argc]
    if len(toks) < argc:
        reasons.append("usage line does not match the argument count")
        return None
    out = []
    for t in toks:
        ph = _token_placeholder(t)
        if ph is None:
            reasons.append(f"could not resolve argument in the usage line: {t!r}")
            return None
        out.append(ph)
    return out


def _python_deps(root: Path, inv: Inventory, text: str, reasons: list[str]) -> list[Dependency]:
    req = next(
        (f.path for f in inv.files if PurePosixPath(f.path).name == "requirements.txt"), None
    )
    if req:
        deps = []
        for line in (root / req).read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$", line)
            if not m or line.startswith(("-", "git+", "http")):
                reasons.append(f"could not parse requirements line: {line[:60]!r}")
                continue
            deps.append(
                Dependency(ecosystem="pip", name=m.group(1), spec=m.group(2).replace(" ", ""))
            )
        return deps
    local = {PurePosixPath(f.path).stem for f in inv.files if f.path.endswith(".py")}
    stdlib = set(sys.stdlib_module_names)
    deps2: list[Dependency] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    for name in sorted(names - stdlib - local):
        pkg = _IMPORT_PKG.get(name)
        if pkg is None:
            reasons.append(f"unknown package for import: {name}")
        else:
            deps2.append(Dependency(ecosystem="pip", name=pkg))
    return deps2
