"""Context Gatherer — collects the information needed to build a target for a CVE.

Sources: OSV (`api.osv.dev`) and NVD 2.0. Both are queried with the CVE ID only.
Output is `CveContext`: affected version ranges, fixed versions, vulnerability
class, mitigation sentences, related CVEs.

Principle: the target is built from HERE, not by looking at the PoC. So every
field carries the source it came from; if two sources disagree, both are kept
and written to the `conflicts` field. No value is picked silently.

Related CVEs: the fact that a CVE's fix was incomplete usually appears not in
that CVE's description but in the NEXT CVE's ("the fix for CVE-2021-41773
in 2.4.50 was insufficient" → CVE-2021-42013). So NVD records that mention
this CVE are searched separately.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from . import net
from .errors import InputError

OSV_URL = "https://api.osv.dev/v1/vulns/{cve}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
NVD_MENTIONS_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={cve}"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Bug types: the one table PYRE has (the context page shows them; `coverage` maps each to the
# observable effect that proves it).
VulnClass = Literal[
    "rce",
    "path_traversal",
    "deserialization",
    "ssrf",
    "sqli",
    "xxe",
    "auth_bypass",
    "info_leak",
    "dos",
    "file_write",
    "xss",
    "csrf",
    "open_redirect",
    "other",
]

CWE_CLASS: dict[str, VulnClass] = {
    **dict.fromkeys(
        ["CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73", "CWE-98", "CWE-552"], "path_traversal"
    ),
    **dict.fromkeys(["CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-917", "CWE-1336"], "rce"),
    "CWE-434": "rce",  # unrestricted upload: an uploaded shell
    "CWE-502": "deserialization",
    "CWE-918": "ssrf",
    "CWE-89": "sqli",
    "CWE-611": "xxe",
    **dict.fromkeys(
        [
            "CWE-284",
            "CWE-285",
            "CWE-287",
            "CWE-288",
            "CWE-290",
            "CWE-306",
            "CWE-307",
            "CWE-425",
            "CWE-521",
            "CWE-522",
            "CWE-639",
            "CWE-798",
            "CWE-862",
            "CWE-863",
            "CWE-1188",
        ],
        "auth_bypass",
    ),
    **dict.fromkeys(["CWE-200", "CWE-532"], "info_leak"),
    **dict.fromkeys(
        ["CWE-400", "CWE-674", "CWE-770", "CWE-835", "CWE-476", "CWE-120", "CWE-787"], "dos"
    ),
    "CWE-79": "xss",
    **dict.fromkeys(["CWE-352", "CWE-1021"], "csrf"),  # 1021: clickjacking, also a victim's click
    "CWE-601": "open_redirect",
}

# Class from the description text (when the CWE is missing or generic: e.g. 3120 CWE-284).
TEXT_CLASS: list[tuple[re.Pattern[str], VulnClass]] = [
    (
        re.compile(
            r"execut\w* arbitrary|remote code execution|code execution|command injection|"
            r"\bRCE\b|template injection|arbitrary (?:code|commands?)\b|"
            r"upload (?:arbitrary|malicious) |webshell|execute (?:os |system )?commands|"
            r"(?:run|execute)\w* (?:arbitrary |user-provided )?(?:java(?:script)? )?code|"
            r"command execution|takeover of",
            re.IGNORECASE,
        ),
        "rce",
    ),
    (
        re.compile(
            r"path traversal|directory traversal|file inclusion|local file|"
            r"(?:read|access|download|obtain|retrieve|disclose)\w* arbitrary files?|"
            r"arbitrary file (?:read|reading|download|disclosure)",
            re.IGNORECASE,
        ),
        "path_traversal",
    ),
    (re.compile(r"deserializ", re.IGNORECASE), "deserialization"),
    (re.compile(r"XML external entit|\bXXE\b", re.IGNORECASE), "xxe"),
    (
        re.compile(
            r"(?:write|create|overwrite|delete)\w* arbitrary files?|arbitrary file "
            r"(?:write|writing|creation|overwrite|deletion)",
            re.IGNORECASE,
        ),
        "file_write",
    ),
    (re.compile(r"server-side request forgery|\bSSRF\b", re.IGNORECASE), "ssrf"),
    (re.compile(r"SQL injection", re.IGNORECASE), "sqli"),
    (
        re.compile(
            r"authentication bypass|bypass (?:the )?authentication|unauthori[sz]ed access|"
            r"unauthenticated access|default (?:credentials?|passwords?)|access control|"
            r"bypass (?:the )?(?:authorization|permission)|\bunauthori[sz]ed\b|"
            r"forced browsing|default token|gain privileges",
            re.IGNORECASE,
        ),
        "auth_bypass",
    ),
    (re.compile(r"sensitive information|information disclosure", re.IGNORECASE), "info_leak"),
    (re.compile(r"denial of service|\bcrash", re.IGNORECASE), "dos"),
    (re.compile(r"cross-site scripting|\bXSS\b", re.IGNORECASE), "xss"),
    (re.compile(r"cross-site request forgery|\bCSRF\b", re.IGNORECASE), "csrf"),
    (re.compile(r"open redirect", re.IGNORECASE), "open_redirect"),
]

# Configuration-dependent conditions and mitigations ("RCE if CGI is also enabled",
# "protected by require all denied", "disabled by default since 2.15.0").
_MITIGATION_HINT = re.compile(
    r"\b(default configuration|by default|disable[sd]?|workaround|mitigat\w*|"
    r"require all denied|not enabled|(?:are|is) (?:also )?enabled|non-default)\b",
    re.IGNORECASE,
)
_INCOMPLETE_FIX = re.compile(r"\b(insufficient|incomplete|did not fully|bypass)\b", re.IGNORECASE)


class VersionRange(BaseModel):
    """Affected version range of a product. If `exact` is set, it is a single version."""

    product: str  # "vendor:product" (CPE) or "Ecosystem:name" (OSV)
    exact: str | None = None
    start: str | None = None
    start_inclusive: bool = True
    end: str | None = None
    end_inclusive: bool = False
    source: Literal["nvd", "osv"]
    cpe: str | None = None

    def contains(self, version: str) -> bool | None:
        """Is `version` in this range? None if the version cannot be compared."""
        v = parse_version(version)
        if v is None:
            return None
        if self.exact is not None:
            e = parse_version(self.exact)
            return None if e is None else v == e
        if self.start is not None:
            s = parse_version(self.start)
            if s is None:
                return None
            if v < s or (v == s and not self.start_inclusive):
                return False
        if self.end is not None:
            e = parse_version(self.end)
            if e is None:
                return None
            if v > e or (v == e and not self.end_inclusive):
                return False
        return True

    def describe(self) -> str:
        if self.exact is not None:
            return f"{self.product} =={self.exact}"
        lo = f"{'>=' if self.start_inclusive else '>'}{self.start}" if self.start else ""
        hi = f"{'<=' if self.end_inclusive else '<'}{self.end}" if self.end else ""
        return f"{self.product} {','.join(p for p in (lo, hi) if p) or '(all versions)'}"


class Reference(BaseModel):
    url: str
    tags: list[str] = Field(default_factory=list)


class RelatedCve(BaseModel):
    cve_id: str
    relation: Literal["incomplete_fix_of", "mentions"]
    summary: str
    affected: list[VersionRange] = Field(default_factory=list)


class SourceStatus(BaseModel):
    status: Literal["ok", "not_found", "error"]
    detail: str = ""


class CveContext(BaseModel):
    cve_id: str
    summary: str = ""
    published: str | None = None
    cwes: list[str] = Field(default_factory=list)
    vuln_classes: list[VulnClass] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)  # in order of importance
    affected: list[VersionRange] = Field(default_factory=list)
    fixed_versions: dict[str, list[str]] = Field(default_factory=dict)  # product -> versions
    mitigations: list[str] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    related: list[RelatedCve] = Field(default_factory=list)
    vulhub_paths: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    sources: dict[str, SourceStatus] = Field(default_factory=dict)
    gathered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    saved_from: datetime | None = None  # a source did not answer: this old copy was used

    @property
    def primary_product(self) -> str | None:
        return self.products[0] if self.products else None

    def ranges_for(self, product: str) -> list[VersionRange]:
        return [r for r in self.affected if r.product == product]


def parse_version(text: str) -> Version | None:
    """Tolerant version parsing ('2.0-beta9' -> 2.0b9; None if it cannot be parsed)."""
    t = text.strip().lower().replace("-beta", "b").replace("-rc", "rc").replace("-alpha", "a")
    try:
        return Version(t)
    except InvalidVersion:
        return None


def normalize_cve(cve_id: str) -> str:
    cve = cve_id.strip().upper()
    if not CVE_RE.match(cve):
        raise InputError(f"invalid CVE ID: {cve_id!r} (expected: CVE-YYYY-NNNN)")
    return cve


# --------------------------------------------------------------------------- NVD


def _nvd_headers() -> dict[str, str]:
    key = os.environ.get("NVD_API_KEY")
    return {"apiKey": key} if key else {}


def _nvd_cve(data: Any) -> dict[str, Any] | None:
    vulns = data.get("vulnerabilities") or []
    return vulns[0]["cve"] if vulns else None


def _english(descs: list[dict[str, Any]]) -> str:
    for d in descs:
        if d.get("lang") == "en":
            return str(d.get("value", ""))
    return str(descs[0].get("value", "")) if descs else ""


def fetch_nvd(fetcher: net.Fetcher, cve: str) -> dict[str, Any] | None:
    """The CVE's NVD record, or None when NVD has none. Other fetch errors propagate."""
    return _nvd_cve(
        net.get_json(fetcher, NVD_URL.format(cve=cve), source="nvd", headers=_nvd_headers())
    )


def nvd_summary(rec: dict[str, Any]) -> str:
    return _english(rec.get("descriptions", []))


def nvd_cwes(rec: dict[str, Any]) -> list[str]:
    return sorted(
        {
            d["value"]
            for w in rec.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("value", "").startswith("CWE-")
        }
    )


def _cpe_product(cpe: str) -> tuple[str, str, str]:
    """'cpe:2.3:a:apache:http_server:2.4.49:...' -> ('a', 'apache:http_server', '2.4.49')."""
    parts = cpe.split(":")
    if len(parts) < 6:
        return ("", cpe, "*")
    return (parts[2], f"{parts[3]}:{parts[4]}", parts[5])


def nvd_ranges(cve: dict[str, Any]) -> list[VersionRange]:
    out: list[VersionRange] = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                part, product, version = _cpe_product(m["criteria"])
                if part != "a":
                    continue  # OS/hardware: platforms that package it, not a target
                r = VersionRange(product=product, source="nvd", cpe=m["criteria"])
                if version not in ("*", "-", ""):
                    r.exact = version
                    upd = m["criteria"].split(":")[6] if len(m["criteria"].split(":")) > 6 else "*"
                    if upd not in ("*", "-", ""):
                        r.exact = f"{version}-{upd}"
                else:
                    if "versionStartIncluding" in m:
                        r.start, r.start_inclusive = m["versionStartIncluding"], True
                    elif "versionStartExcluding" in m:
                        r.start, r.start_inclusive = m["versionStartExcluding"], False
                    if "versionEndIncluding" in m:
                        r.end, r.end_inclusive = m["versionEndIncluding"], True
                    elif "versionEndExcluding" in m:
                        r.end, r.end_inclusive = m["versionEndExcluding"], False
                out.append(r)
    return out


# --------------------------------------------------------------------------- OSV


def _ranges_from_aliases(
    fetcher: net.Fetcher, osv: dict[str, Any], ctx: CveContext
) -> list[VersionRange]:
    """When neither NVD (no CPE configuration yet) nor OSV's CVE record (git ranges only) names
    a version, the GitHub advisory the record aliases usually does, per package: `npm:vite`."""
    out: list[VersionRange] = []
    for alias in osv.get("aliases") or []:
        if not str(alias).startswith("GHSA-"):
            continue
        try:
            ghsa = net.get_json(fetcher, OSV_URL.format(cve=alias), source="osv")
        except net.FetchError:
            continue
        ranges, fixed = osv_ranges(ghsa)
        for prod, vers in fixed.items():
            ctx.fixed_versions.setdefault(prod, []).extend(vers)
        out.extend(ranges)
    return out


def osv_ranges(data: dict[str, Any]) -> tuple[list[VersionRange], dict[str, list[str]]]:
    """OSV ranges and 'fixed' versions. For GIT ranges the version is read from the
    `extracted_events` field that OSV derives from the CPE (commit hashes are of no use)."""
    ranges: list[VersionRange] = []
    fixed: dict[str, list[str]] = {}
    for aff in data.get("affected", []):
        pkg = aff.get("package") or {}
        pkg_name = f"{pkg['ecosystem']}:{pkg['name']}" if pkg.get("name") else None
        for rng in aff.get("ranges", []):
            if rng.get("type") in ("SEMVER", "ECOSYSTEM") and pkg_name:
                ranges.extend(_events_to_ranges(pkg_name, rng.get("events", []), None, fixed))
            for ext in (rng.get("database_specific") or {}).get("extracted_events", []):
                cpe = ext.get("cpe")
                if not cpe:
                    continue
                part, product, _v = _cpe_product(cpe)
                if part != "a":
                    continue
                ranges.extend(_events_to_ranges(product, ext.get("range", []), cpe, fixed))
    return ranges, fixed


def _events_to_ranges(
    product: str, events: list[dict[str, str]], cpe: str | None, fixed: dict[str, list[str]]
) -> list[VersionRange]:
    out: list[VersionRange] = []
    cur: VersionRange | None = None
    for ev in events:
        if "introduced" in ev:
            intro = ev["introduced"]
            cur = VersionRange(
                product=product, source="osv", cpe=cpe, start=None if intro == "0" else intro
            )
        elif cur is not None and "fixed" in ev:
            cur.end, cur.end_inclusive = ev["fixed"], False
            fixed.setdefault(product, []).append(ev["fixed"])
            out.append(cur)
            cur = None
        elif cur is not None and "last_affected" in ev:
            if cur.start == ev["last_affected"]:
                cur = VersionRange(product=product, source="osv", cpe=cpe, exact=cur.start)
            else:
                cur.end, cur.end_inclusive = ev["last_affected"], True
            out.append(cur)
            cur = None
    if cur is not None:
        out.append(cur)  # open range: all versions since introduced
    return out


# --------------------------------------------------------------------- gathering


def classify_with_reasons(cwes: list[str], text: str) -> dict[VulnClass, str]:
    """Every bug type the description's wording or the CWEs name, with why (wording first)."""
    found: dict[VulnClass, str] = {}
    for pat, cls in TEXT_CLASS:
        m = pat.search(text)
        if m and cls not in found:
            found[cls] = f'description: "{m.group(0)}"'
    for cwe in cwes:
        cls2 = CWE_CLASS.get(cwe)
        if cls2 and cls2 not in found:
            found[cls2] = cwe
    return found


def classify(cwes: list[str], text: str) -> list[VulnClass]:
    found = list(classify_with_reasons(cwes, text))
    # If path traversal and RCE wording appear together (41773), path traversal is primary.
    if (
        "path_traversal" in found
        and found[0] == "rce"
        and any(CWE_CLASS.get(c) == "path_traversal" for c in cwes)
    ):
        found.remove("path_traversal")
        found.insert(0, "path_traversal")
    return found or ["other"]


def mitigation_sentences(text: str) -> list[str]:
    sents = re.split(r"(?<=[.!?])\s+", text)
    return [s.strip() for s in sents if _MITIGATION_HINT.search(s)]


def _rank_products(ranges: list[VersionRange], summary: str) -> list[str]:
    counts = Counter(r.product for r in ranges)
    low = summary.lower()

    def score(p: str) -> tuple[int, int]:
        vendor, _, name = p.partition(":")
        words = name.replace("_", " ")
        mentioned = int(words in low or name in low or (vendor in low and words.split()[0] in low))
        return (mentioned, counts[p])

    return sorted(counts, key=score, reverse=True)


def _conflicts(nvd: list[VersionRange], osv: list[VersionRange]) -> list[str]:
    """Records OSV ranges that have no counterpart in NVD as conflicts."""

    def key(r: VersionRange) -> tuple[Any, ...]:
        return (r.product, r.exact, r.start, r.start_inclusive, r.end, r.end_inclusive)

    nvd_keys = {key(r) for r in nvd}
    out = []
    for r in osv:
        if key(r) not in nvd_keys and any(n.product == r.product for n in nvd):
            out.append(f"OSV range not in NVD: {r.describe()}")
    return out


def gather(cve_id: str, fetcher: net.Fetcher, *, follow_related: bool = True) -> CveContext:
    cve = normalize_cve(cve_id)
    ctx = CveContext(cve_id=cve)

    nvd_ranges_: list[VersionRange] = []
    nvd_rec: dict[str, Any] | None = None
    try:
        nvd_rec = fetch_nvd(fetcher, cve)
        if nvd_rec is None:
            ctx.sources["nvd"] = SourceStatus(status="not_found")
        else:
            ctx.sources["nvd"] = SourceStatus(status="ok")
            ctx.summary = nvd_summary(nvd_rec)
            ctx.published = nvd_rec.get("published")
            ctx.cwes = nvd_cwes(nvd_rec)
            nvd_ranges_ = nvd_ranges(nvd_rec)
            ctx.references = [
                Reference(url=r["url"], tags=r.get("tags", []))
                for r in nvd_rec.get("references", [])
            ]
    except net.FetchNotFound:
        ctx.sources["nvd"] = SourceStatus(status="not_found")
    except net.FetchError as exc:
        ctx.sources["nvd"] = SourceStatus(status="error", detail=str(exc))

    osv_ranges_: list[VersionRange] = []
    try:
        osv = net.get_json(fetcher, OSV_URL.format(cve=cve), source="osv")
        ctx.sources["osv"] = SourceStatus(status="ok")
        osv_ranges_, fixed = osv_ranges(osv)
        for prod, vers in fixed.items():
            ctx.fixed_versions.setdefault(prod, []).extend(vers)
        if not ctx.summary:
            ctx.summary = str(osv.get("details") or osv.get("summary") or "")
        if not nvd_ranges_ and not osv_ranges_:
            osv_ranges_ = _ranges_from_aliases(fetcher, osv, ctx)
    except net.FetchNotFound:
        ctx.sources["osv"] = SourceStatus(status="not_found")
    except net.FetchError as exc:
        ctx.sources["osv"] = SourceStatus(status="error", detail=str(exc))

    # NVD 'versionEndExcluding' is the fixed version.
    for r in nvd_ranges_:
        if r.end and not r.end_inclusive:
            ctx.fixed_versions.setdefault(r.product, []).append(r.end)
    ctx.fixed_versions = {
        p: sorted(set(v), key=lambda s: parse_version(s) or Version("0"))
        for p, v in ctx.fixed_versions.items()
    }

    ctx.affected = _dedupe(nvd_ranges_ + osv_ranges_)
    ctx.conflicts = _conflicts(nvd_ranges_, osv_ranges_)
    ctx.products = _rank_products(ctx.affected, ctx.summary)
    ctx.vuln_classes = classify(ctx.cwes, ctx.summary)
    ctx.mitigations = mitigation_sentences(ctx.summary)

    if follow_related and ctx.sources.get("nvd", SourceStatus(status="error")).status == "ok":
        ctx.related = _related(cve, fetcher)
        if not ctx.sources.get("nvd_mentions"):
            ctx.sources["nvd_mentions"] = SourceStatus(status="ok")
    ctx.saved_from = getattr(fetcher, "saved_from", None)
    return ctx


def _dedupe(ranges: list[VersionRange]) -> list[VersionRange]:
    seen: set[tuple[Any, ...]] = set()
    out = []
    for r in ranges:
        k = (r.product, r.exact, r.start, r.start_inclusive, r.end, r.end_inclusive)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


def _related(cve: str, fetcher: net.Fetcher) -> list[RelatedCve]:
    try:
        data = net.get_json(
            fetcher, NVD_MENTIONS_URL.format(cve=cve), source="nvd", headers=_nvd_headers()
        )
    except net.FetchError:
        return []
    out: list[RelatedCve] = []
    for v in data.get("vulnerabilities", []):
        rec = v["cve"]
        if rec["id"].upper() == cve:
            continue
        text = _english(rec.get("descriptions", []))
        incomplete = bool(
            re.search(
                rf"fix(?:es)? (?:for|of|to address|addressing) {re.escape(cve)}",
                text,
                re.IGNORECASE,
            )
            and _INCOMPLETE_FIX.search(text)
        )
        out.append(
            RelatedCve(
                cve_id=rec["id"],
                relation="incomplete_fix_of" if incomplete else "mentions",
                summary=text,
                affected=nvd_ranges(rec),
            )
        )
    return out
