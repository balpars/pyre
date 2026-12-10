"""Bypass probe in the lab (`pyre bypass <cve>`): screen every variation, probe the survivors.

Each (candidate, target) is one fresh, fully sensed verifier detonation, judged by the exploit
check, as in the version sweep. Screening runs every candidate once on the vulnerable build; only
those that reach the bug there go on to the fixed releases, the newest release and the mitigated
configuration (see `pyre.bypass`).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .. import bypass, context, net, sweep, target_builder, target_select
from ..bypass import BypassResult, Candidate, Probe, Target
from ..context import CveContext, RelatedCve
from ..errors import NotReadyError, PyreError
from ..models import ExploitOutcome
from ..target_builder import TargetPlan
from ..verify import RunVariant
from .sweep_run import image_for, version_plan, version_repo, with_requests

BYPASS_DIR = "_bypass"


def candidates(tp: TargetPlan, extra: list[Candidate] | None = None) -> list[Candidate]:
    """Everything the probe may try: the catalog's requests, the mechanical rewrites of each of
    them and any extra (model) candidates. `screen` tries only the rewrites of those that work."""
    catalog = _catalog(tp)
    return [*catalog, *variations(catalog, catalog, extra)]


def _catalog(tp: TargetPlan) -> list[Candidate]:
    if tp.entry is None or not tp.verifiable:
        raise NotReadyError(f"{tp.cve_id}: no verifier in the catalog, nothing to vary")
    ver = tp.entry.verifier
    return bypass.from_catalog(ver.requests, ver.variants)


def variations(
    catalog: list[Candidate], bases: list[Candidate], extra: list[Candidate] | None = None
) -> list[Candidate]:
    """The mechanical rewrites of each base (named `<base>+<rewrite>` unless the base is the
    main request), then the extra candidates; nothing already in the catalog or seen before."""
    taken = [str(r.get("path")) for c in catalog for r in c.requests]
    out: list[Candidate] = []
    for base in bases:
        for m in bypass.mechanical(base.requests, taken=taken):
            name = m.name if base.name == bypass.BASE else f"{base.name}+{m.name}"
            taken += [str(r.get("path")) for r in m.requests]
            out.append(m.model_copy(update={"name": name}))
    names = {c.name for c in [*catalog, *out]}
    out += [c for c in extra or [] if c.name not in names]
    return out


TryOne = Callable[[Candidate, str], Probe]  # (candidate, progress label) -> probe


def screen(
    tp: TargetPlan, try_one: TryOne, extra: list[Candidate] | None = None
) -> tuple[list[Candidate], list[Probe]]:
    """Screening in two rounds on the vulnerable build: the catalog's own requests, then the
    rewrites of every one that reached the bug (of the main request if none did) and the extra
    candidates. A setup without the main request's route (httpd with no `/icons/` alias) still
    gets the rewrites of the request that works there (`/cgi-bin/`)."""
    catalog = _catalog(tp)
    probes = [try_one(c, f"[screen {i}/{len(catalog)}]") for i, c in enumerate(catalog, 1)]
    working = [c for c, p in zip(catalog, probes, strict=True) if p.outcome is ExploitOutcome.HIT]
    rest = variations(catalog, working or catalog[:1], extra)
    probes += [try_one(c, f"[vary {i}/{len(rest)}]") for i, c in enumerate(rest, 1)]
    return [*catalog, *rest], probes


def targets(ctx: CveContext, tp: TargetPlan, available: list[str]) -> list[Target]:
    product = tp.choice.product or ctx.primary_product or ""
    own = ctx.ranges_for(product)
    related = sweep.related_ranges(ctx, product)
    vuln = tp.choice.vulnerable
    flavor = vuln.flavor if vuln else ""  # "-fpm": every release is built in the same flavor
    out = [
        Target(
            kind="vulnerable",
            version=vuln.version if vuln else "?",
            image=tp.variants.get("vulnerable", "?"),
        )
    ]
    for v, kind in bypass.fixed_versions(available, own):
        says = sweep.advisory_says(v, own, related)
        out.append(
            Target(kind=kind, version=v, image=image_for(product, v + flavor), advisory=says)
        )
    if "mitigated" in tp.variants:
        version = tp.choice.mitigated.version if tp.choice.mitigated else "?"
        out.append(
            Target(
                kind="mitigated",
                version=version,
                image=tp.variants["mitigated"],
                advisory="mitigated",
            )
        )
    return out


def run(
    ctx: CveContext,
    tp: TargetPlan,
    available: list[str],
    run_variant: RunVariant,
    *,
    extra: list[Candidate] | None = None,
    model: bypass.ModelProposal | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> BypassResult:
    _catalog(tp)  # fails early when there is nothing to vary
    tgts = targets(ctx, tp, available)
    vulnerable, rest = tgts[0], tgts[1:]

    def one(c: Candidate, t: Target, step: str) -> Probe:
        progress(f"{step} {c.name} ({c.source}) on {t.label} · {t.image}")
        probe = Probe(candidate=c.name, target=t.label)
        try:
            outcome, run_id = run_variant(_plan_for(tp, t, c.requests), _variant_of(t))
            probe = probe.model_copy(update={"outcome": outcome, "run_id": run_id})
        except PyreError as exc:
            probe = probe.model_copy(update={"error": str(exc)[:300]})
        progress(f"    → {probe.outcome.value if probe.outcome else 'error: ' + str(probe.error)}")
        return probe

    cands, screened = screen(tp, lambda c, step: one(c, vulnerable, step), extra)
    result = BypassResult(
        cve_id=ctx.cve_id,
        product=tp.choice.product or ctx.primary_product or "",
        candidates=cands,
        targets=tgts,
        model=model,
        screened=screened,
    )
    alive = [c for c in cands if c.name in set(result.alive)]
    total = len(alive) * len(rest)
    n = 0
    for t in rest:
        for c in alive:
            n += 1
            result.probes.append(one(c, t, f"[probe {n}/{total}]"))
    result.findings = bypass.judge(result)
    result.summary = bypass.summarize(result)
    return result


def _variant_of(t: Target) -> str:
    return "mitigated" if t.kind == "mitigated" else "vulnerable"


def _plan_for(tp: TargetPlan, t: Target, requests: list[dict[str, Any]]) -> TargetPlan:
    """The CVE's target as the probe needs it: the vulnerable and mitigated builds as planned,
    a fixed or newest release with only the version changed (as in the sweep)."""
    if t.kind in ("vulnerable", "mitigated"):
        return with_requests(tp, requests)
    return with_requests(version_plan(tp, t.image), requests)


def prepare(cve_id: str, fetcher: net.Fetcher) -> tuple[CveContext, TargetPlan, list[str]]:
    """The CVE's context, its ready target plan and the product's released versions."""
    ctx = context.gather(cve_id, fetcher)
    plan = target_builder.plan(ctx.cve_id, fetcher, ctx=ctx)
    if plan.status != "ready":
        raise PyreError(f"target plan not ready: {'; '.join(plan.problems)}")
    product = plan.choice.product or ctx.primary_product or ""
    repo = version_repo(product)
    if repo is None:
        raise PyreError(f"no version source for {product}")
    flavor = plan.choice.vulnerable.flavor if plan.choice.vulnerable else ""
    ctx = with_catalog_related(ctx, plan, fetcher)
    return ctx, plan, target_select.RegistryVersions(fetcher).versions(repo, flavor)


def with_catalog_related(ctx: CveContext, tp: TargetPlan, fetcher: net.Fetcher) -> CveContext:
    """The catalog's later bypasses of this CVE's fix (`related_cves`), added to the context's
    related CVEs with their own ranges: a hit inside them is known, not new."""
    if tp.entry is None:
        return ctx
    known = {r.cve_id for r in ctx.related}
    product = tp.choice.product or ctx.primary_product or ""
    catalog = target_select.load_products()
    same = {k for k, info in catalog.items() if info == catalog.get(product)} | {product}
    extra = []
    for cve in tp.entry.related_cves:
        if cve in known:
            continue
        rel = context.gather(cve, fetcher)
        # the same product under another name (`npm:vite` for `vitejs:vite`) counts as this one
        ranges = [
            r.model_copy(update={"product": product}) for r in rel.affected if r.product in same
        ]
        extra.append(
            RelatedCve(
                cve_id=rel.cve_id,
                relation="incomplete_fix_of",
                summary=rel.summary[:300],
                affected=ranges,
            )
        )
    return ctx.model_copy(update={"related": [*ctx.related, *extra]}) if extra else ctx
