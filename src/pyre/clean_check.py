"""Clean check export, the pure part.

Everything here is deterministic and needs no lab:

- step 1, `extract_requests`: the HTTP requests the researcher box sent to the target, from the
  recorded flows. Flows to anything else are ignored, so nothing the PoC did to the person running
  it can enter the check. No code, file or destination is taken from the PoC.
- step 4, `derive_matcher`: the condition that says "vulnerable", from the target's responses on
  the vulnerable, patched and mitigated variants.
- step 6, `to_nuclei` / `to_metasploit` / `to_nasl`: render one `CleanCheck` into each format.

The lab steps (minimize by replay, validate) live in `lab/clean_run.py`.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, Field

from .artifacts import EventKind, Observation, Role
from .errors import PyreError

CANARY_PREFIX = "PYRE-CANARY-"
CANARY_VAR = "canary_path"
MARKER_VAR = "marker"
_METHOD_RE = re.compile(r"^[A-Z]{3,10}$")
_STATUS_RE = re.compile(r"^HTTP/1\.[01] (\d{3})")
# Headers the replay sets itself (connection handling) or that tie a request to one host.
_DROP_HEADERS = {"host", "connection", "keep-alive", "proxy-connection", "content-length"}


class CleanCheckError(PyreError):
    """No clean check can be built from this run (the reason is the message)."""


class HttpRequest(BaseModel):
    method: str
    target: str  # request-target exactly as sent (no normalization)
    headers: list[tuple[str, str]] = Field(default_factory=list)  # without Host / Connection
    body: str = ""

    def key(self) -> str:
        return json.dumps([self.method, self.target, self.headers, self.body])

    def with_values(self, values: dict[str, str]) -> HttpRequest:
        """`{{name}}` variables replaced by their values (the lab replays the defaults)."""

        def sub(text: str) -> str:
            for name, val in values.items():
                text = text.replace("{{" + name + "}}", val)
            return text

        return HttpRequest(
            method=self.method,
            target=sub(self.target),
            headers=[(k, sub(v)) for k, v in self.headers],
            body=sub(self.body),
        )


class HttpResponse(BaseModel):
    status: int
    body: str = ""


class Matcher(BaseModel):
    """`status` equals and (if set) `word` appears in the body of the LAST request's response."""

    status: int
    word: str | None = None

    def matches(self, resp: HttpResponse | None) -> bool:
        if resp is None or resp.status != self.status:
            return False
        return self.word is None or self.word in resp.body


class VariantResult(BaseModel):
    variant: str
    run_id: str
    works: str  # exploit check outcome from target telemetry
    threat: str  # threat check outcome
    status: int | None = None  # the last request's response status, if captured
    matcher_hit: bool | None = None


class ToolRun(BaseModel):
    """One exported file run by its own tool against one lab variant (second validation layer)."""

    tool: str  # nuclei | metasploit | openvas
    variant: str
    matched: bool | None  # None: the tool did not run to completion
    detail: str = ""


class CleanCheck(BaseModel):
    cve_id: str
    source_run: str
    source_verdict: str
    impact: str | None = None
    requests: list[HttpRequest]
    variables: dict[str, str] = Field(default_factory=dict)  # name -> lab default
    matcher: Matcher | None = None
    validation: list[VariantResult] = Field(default_factory=list)
    minimize_runs: int = 0
    tool_runs: list[ToolRun] = Field(default_factory=list)

    def tool_passed(self, tool: str) -> bool | None:
        """Matched on vulnerable and on no other variant; None if the tool was not run."""
        by = {r.variant: r for r in self.tool_runs if r.tool == tool}
        if not by:
            return None
        vuln = by.get("vulnerable")
        others = [r for v, r in by.items() if v != "vulnerable"]
        return (
            bool(vuln and vuln.matched) and bool(others) and all(r.matched is False for r in others)
        )

    @property
    def validated(self) -> bool:
        """HIT / MISS / MISS from telemetry, Threat SAFE on vulnerable, and the matcher agrees."""
        by = {v.variant: v for v in self.validation}
        vuln = by.get("vulnerable")
        if vuln is None or vuln.works != "hit" or vuln.threat != "safe" or not vuln.matcher_hit:
            return False
        others = [by[v] for v in ("patched", "mitigated") if v in by]
        return bool(others) and all(o.works == "miss" and o.matcher_hit is False for o in others)

    def lab_requests(self) -> list[HttpRequest]:
        return [r.with_values(self.variables) for r in self.requests]

    def check_id(self) -> str:
        digest = hashlib.sha256(json.dumps([r.key() for r in self.requests]).encode()).hexdigest()[
            :8
        ]
        return f"pyre-{self.cve_id.lower()}-{digest}"


# ---------- step 1: extract ----------


def parse_requests(data: str) -> list[HttpRequest]:
    """HTTP/1.x requests in one flow's client→server bytes (pipelined requests split)."""
    out: list[HttpRequest] = []
    rest = data
    while rest:
        head, sep, after = rest.partition("\r\n\r\n")
        if not sep:
            break
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not _METHOD_RE.match(parts[0]) or not parts[2].startswith("HTTP/1."):
            break
        headers: list[tuple[str, str]] = []
        length = 0
        for line in lines[1:]:
            name, _, value = line.partition(":")
            name, value = name.strip(), value.strip()
            if name.lower() == "content-length" and value.isdigit():
                length = int(value)
            if name and name.lower() not in _DROP_HEADERS:
                headers.append((name, value))
        out.append(
            HttpRequest(method=parts[0], target=parts[1], headers=headers, body=after[:length])
        )
        rest = after[length:]
    return out


def extract_requests(obs: Observation) -> list[HttpRequest]:
    """Researcher → target HTTP requests in capture order, exact duplicates merged."""
    targets = set(obs.target_hosts)
    seen: set[str] = set()
    out: list[HttpRequest] = []
    flows = sorted(
        (e for e in obs.events if e.kind is EventKind.FLOW and e.role is Role.RESEARCHER),
        key=lambda e: e.ts,
    )
    for ev in flows:
        if not ev.dst or ev.dst.rpartition(":")[0] not in targets or not ev.data:
            continue
        for req in parse_requests(ev.data):
            if req.key() not in seen:
                seen.add(req.key())
                out.append(req)
    return out


def extract_responses(obs: Observation) -> list[HttpResponse]:
    """Target → researcher HTTP responses in capture order, exact duplicates merged."""
    seen: set[str] = set()
    out: list[HttpResponse] = []
    research = obs.researcher_host or ""
    flows = sorted(
        (e for e in obs.events if e.kind is EventKind.FLOW and e.role is Role.TARGET),
        key=lambda e: e.ts,
    )
    for ev in flows:
        if not ev.data or not ev.dst or ev.dst.rpartition(":")[0] != research:
            continue
        m = _STATUS_RE.match(ev.data)
        if not m or ev.data in seen:  # the same flow is captured on both sides
            continue
        seen.add(ev.data)
        _, _, body = ev.data.partition("\r\n\r\n")
        out.append(HttpResponse(status=int(m.group(1)), body=body))
    return out


def templatize(
    requests: Sequence[HttpRequest], obs: Observation
) -> tuple[list[HttpRequest], dict[str, str]]:
    """Turn the lab canary path into the `canary_path` variable, so the assessor changes one value.

    In a form body the path arrives percent-encoded (`%2Fpyre-canary%2F…`); it becomes the same
    variable, sent unencoded (a form value may hold `/` as is), so one value fits every format."""
    variables: dict[str, str] = {}
    paths = sorted(obs.canaries, key=len, reverse=True)
    out: list[HttpRequest] = []
    for req in requests:
        target, body = req.target, req.body
        form = any(
            k.lower() == "content-type" and "x-www-form-urlencoded" in v.lower()
            for k, v in req.headers
        )
        for path in paths:
            quoted = urllib.parse.quote(path, safe="")
            if form and quoted != path and quoted in body:
                variables[CANARY_VAR] = path
                body = body.replace(quoted, "{{" + CANARY_VAR + "}}")
            if path in target or path in body:
                variables[CANARY_VAR] = path
                target = target.replace(path, "{{" + CANARY_VAR + "}}")
                body = body.replace(path, "{{" + CANARY_VAR + "}}")
        out.append(HttpRequest(method=req.method, target=target, headers=req.headers, body=body))
    return out, variables


# ---------- step 4: detect ----------


def derive_matcher(
    vulnerable: HttpResponse | None, others: Iterable[HttpResponse | None]
) -> Matcher:
    """Status of the vulnerable response, plus the canary marker if the body carries it.

    The matcher must match the vulnerable response and none of the others; otherwise there is
    no response-only way to tell them apart and no check is exported.
    """
    if vulnerable is None:
        raise CleanCheckError("no response from the vulnerable target was captured")
    others = list(others)
    word = CANARY_PREFIX if CANARY_PREFIX in vulnerable.body else None
    matcher = Matcher(status=vulnerable.status, word=word)
    if any(matcher.matches(o) for o in others):
        raise CleanCheckError(
            "the vulnerable target's response is not distinguishable from the patched/mitigated ones"
        )
    return matcher


# ---------- step 6: render ----------

_NUCLEI_SEVERITY = {"rce": "critical", "info-leak": "high", "auth-bypass": "high", "dos": "medium"}


_VAR = re.compile(r"\{\{(\w+)\}\}")
# Stands for the Content-Length of a body that holds variables: its value is known only once the
# tool fills them in, so each format renders it as its own length expression.
_LENGTH_VAR = "pyre_content_length"


def _body_length(body: str) -> tuple[list[str], int]:
    """The variables in a body and the byte length of everything else."""
    return _VAR.findall(body), len(_VAR.sub("", body).encode())


def _raw(req: HttpRequest, host: str) -> str:
    lines = [f"{req.method} {req.target} HTTP/1.1", f"Host: {host}"]
    lines += [f"{k}: {v}" for k, v in req.headers]
    if req.body:
        names, _ = _body_length(req.body)
        length = "{{" + _LENGTH_VAR + "}}" if names else str(len(req.body.encode()))
        lines.append(f"Content-Length: {length}")
    lines.append("Connection: close")
    return "\r\n".join(lines) + "\r\n\r\n" + req.body


def _provenance(check: CleanCheck) -> str:
    ok = "passed" if check.validated else "NOT passed"
    return (
        f"Generated by PYRE from run {check.source_run} ({check.source_verdict}). Built only from the "
        f"request that reached the target, never from the PoC's code. Lab validation {ok}: "
        + ", ".join(f"{v.variant}={v.works}" for v in check.validation)
        + f". Before use, set {CANARY_VAR} to a file you expect on the target and the marker to text it contains."
    )


def _yaml_str(text: str) -> str:
    return json.dumps(text)  # a JSON string is a valid YAML double-quoted scalar


def to_nuclei(check: CleanCheck) -> str:
    m = _need_matcher(check)
    sev = _NUCLEI_SEVERITY.get(check.impact or "", "unknown")
    variables = dict(check.variables)  # nuclei expands these in raw requests, not in matchers
    lines = [
        f"id: {check.check_id()}",
        "",
        "info:",
        f"  name: {check.cve_id} detection (PYRE clean check)",
        "  author: pyre",
        f"  severity: {sev}",
        f"  description: {_yaml_str(_provenance(check))}",
        "  reference:",
        f"    - https://nvd.nist.gov/vuln/detail/{check.cve_id}",
        "  metadata:",
        f"    pyre-source-run: {check.source_run}",
        f"    pyre-validated: {str(check.validated).lower()}",
        f"  tags: {check.cve_id.lower()},cve,pyre",
        "",
    ]
    if variables:
        lines.append("variables:")
        lines += [f"  {k}: {_yaml_str(v)}" for k, v in variables.items()]
        lines.append("")
    lines += ["http:", "  - raw:"]
    for req in check.requests:
        head, _, body = _raw(req, "{{Hostname}}").partition("\r\n\r\n")
        names, rest = _body_length(body)
        # nuclei sends an unsafe request's Content-Length as written: count the filled-in values.
        length = " + ".join([*(f"len({n})" for n in names), str(rest)])
        head = head.replace("{{" + _LENGTH_VAR + "}}", "{{" + length + "}}")
        # `|+` keeps the blank line that ends the headers; with a body, `|-` adds nothing after it.
        lines.append("      - |-" if body else "      - |+")
        lines += [f"        {ln}".rstrip() for ln in head.split("\r\n")]
        lines.append("")
        lines += [f"        {ln}".rstrip() for ln in body.split("\n")] if body else []
    lines += [
        "    unsafe: true  # send the request target exactly as written (no path normalization)",
        "    matchers-condition: and",
        "    matchers:",
        "      - type: status",
        f"        status: [{m.status}]",
    ]
    if m.word is not None:
        lines += [
            "      - type: word",
            "        part: body",
            "        words:",
            f"          - {_yaml_str(m.word)}  # the marker (nuclei does not expand variables here)",
        ]
    return "\n".join(lines) + "\n"


def _rb(text: str) -> str:
    return json.dumps(text).replace("#{", "\\#{")  # a JSON string is a valid Ruby string literal


def _rb_interp(text: str) -> str:
    """A Ruby string literal with `{{var}}` as datastore interpolation."""
    lit = _rb(text)
    return re.sub(r"\{\{(\w+)\}\}", lambda mm: "#{datastore['" + mm.group(1).upper() + "']}", lit)


def to_metasploit(check: CleanCheck) -> str:
    m = _need_matcher(check)
    num = check.cve_id.split("-", 1)[1]
    opts = [
        f"OptString.new('{k.upper()}', [true, {_rb('lab default, ' + k)}, {_rb(v)}])"
        for k, v in check.variables.items()
    ]
    if m.word is not None:
        opts.append(
            f"OptString.new('MARKER', [true, 'Body text that proves the read', {_rb(m.word)}])"
        )
    sends = []
    for i, req in enumerate(check.requests):
        hdrs = ", ".join(f"{_rb(k)} => {_rb_interp(v)}" for k, v in req.headers)
        args = [f"'method' => {_rb(req.method)}", f"'uri' => {_rb_interp(req.target)}"]
        if hdrs:
            args.append(f"'headers' => {{ {hdrs} }}")
        if req.body:
            args.append(f"'data' => {_rb_interp(req.body)}")
        sends.append(f"    res = send_request_raw({{ {', '.join(args)} }})  # request {i + 1}")
    cond = f"res && res.code == {m.status}"
    if m.word is not None:
        cond += " && res.body.to_s.include?(datastore['MARKER'])"
    return f"""##
# PYRE clean check: {check.cve_id} (detection only, no exploitation).
# {_provenance(check)}
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  def initialize(info = {{}})
    super(
      update_info(
        info,
        'Name' => {_rb(check.cve_id + " detection (PYRE clean check)")},
        'Description' => {_rb(_provenance(check))},
        'Author' => ['PYRE clean check export'],
        'License' => MSF_LICENSE,
        'References' => [['CVE', {_rb(num)}]],
        'Notes' => {{
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }}
      )
    )
    register_options([
      Opt::RPORT(80),
      {("," + chr(10) + "      ").join(opts)}
    ])
  end

  def run_host(ip)
{chr(10).join(sends)}
    if {cond}
      print_good("#{{ip}}:#{{rport}} - vulnerable to {check.cve_id}")
      report_vuln(host: ip, port: rport, name: name, refs: references)
    else
      print_status("#{{ip}}:#{{rport}} - not vulnerable (status #{{res ? res.code : 'none'}})")
    end
  end
end
"""


def _nasl(text: str) -> str:
    """A NASL string("...") literal: escapes are interpreted inside string()."""
    esc = text.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
    return f'"{esc}"'


def to_nasl(check: CleanCheck) -> str:
    m = _need_matcher(check)
    oid_tail = int(hashlib.sha256(check.check_id().encode()).hexdigest()[:6], 16)
    prefs = []
    reads = []
    for i, (k, v) in enumerate(check.variables.items(), start=1):
        prefs.append(
            f'  script_add_preference(name:"{k}", type:"entry", value:{_nasl(v)}, id:{i});'
        )
        reads.append(f'{k} = script_get_preference("{k}", id:{i});\nif (!{k}) {k} = {_nasl(v)};')
    word = ""
    if m.word is not None:
        n = len(check.variables) + 1
        prefs.append(
            f'  script_add_preference(name:"marker", type:"entry", value:{_nasl(m.word)}, id:{n});'
        )
        reads.append(
            f'marker = script_get_preference("marker", id:{n});\nif (!marker) marker = {_nasl(m.word)};'
        )
        word = " && marker >< res"

    def expr(text: str, length: str = "") -> str:
        pieces = _VAR.split(text)
        out = [
            _nasl(p) if i % 2 == 0 else (length if p == _LENGTH_VAR else p)
            for i, p in enumerate(pieces)
            if p or i % 2
        ]
        return ", ".join(out) if out else '""'

    sends = []
    for req in check.requests:
        raw = _raw(req, "{{host}}")
        names, rest = _body_length(req.body)
        length = " + ".join([*(f"strlen({n})" for n in names), str(rest)])
        raw_expr = expr(raw, f"({length})")
        sends.append(
            "soc = open_sock_tcp(port);\nif (!soc) exit(0);\n"
            f"req = string({raw_expr});\n"
            "send(socket:soc, data:req);\nres = recv(socket:soc, length:65535);\nclose(soc);"
        )
    return f"""# PYRE clean check: {check.cve_id} (detection only, no exploitation).
# {_provenance(check)}
# Self-contained: needs no include files, so it also runs under the standalone openvas-nasl.
# The OID below is a local one. Replace it before adding the script to a feed.

if (description) {{
  script_oid("1.3.6.1.4.1.25623.1.0.99{oid_tail:07d}");
  script_version("2026-12-03T00:00:00+0000");
  script_name({_nasl(check.cve_id + " detection (PYRE clean check)")});
  script_category(ACT_GATHER_INFO);
  script_family("Web application abuses");
  script_copyright("PYRE");
  script_cve_id({_nasl(check.cve_id)});
  script_require_ports("Services/www", 80);
{chr(10).join(prefs)}
  script_tag(name:"summary", value:{_nasl(_provenance(check))});
  script_tag(name:"qod_type", value:"remote_vul");
  exit(0);
}}

port = get_kb_item("Services/www");
if (!port) port = 80;
host = get_host_name();
{chr(10).join(reads)}

{(chr(10) + chr(10)).join(sends)}

if (res =~ "^HTTP/1\\.[01] {m.status}"{word}) {{
  security_message(port:port, data:"Vulnerable to {check.cve_id} (PYRE clean check).");
  exit(0);
}}
exit(99);
"""


def _need_matcher(check: CleanCheck) -> Matcher:
    if check.matcher is None:
        raise CleanCheckError("the check has no matcher yet (run the lab steps first)")
    return check.matcher
