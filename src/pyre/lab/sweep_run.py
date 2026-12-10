"""Version sweep in the lab (`pyre sweep <cve>`): build each version, attack it, compare.

For every version from `sweep.pick_versions` and every request set (the catalog verifier and its
variants), one fresh, fully sensed verifier detonation, judged by the exploit check. The build is
the CVE's lab target with only the version changed: a Vulhub environment keeps its configuration
and gets `FROM <official image>:<version>`; a recipe is built at that package version.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from .. import context, net, sweep, target_builder, target_select
from ..context import CveContext
from ..errors import NotReadyError, PyreError
from ..models import ExploitOutcome
from ..target_builder import TargetPlan
from .shell import Shell
from .verify_run import make_run_variant

SWEEP_DIR = "_sweep"
_FROM = re.compile(r"^(\s*FROM\s+(?:--platform=\S+\s+)?)(\S+)", re.IGNORECASE | re.MULTILINE)


def version_repo(product: str) -> str | None:
    """Where the product's versions come from: npm for a recipe, else the official image repo."""
    info = target_select.load_products().get(product)
    if info is None:
        return None
    if info.kind == "recipe":
        return info.version_source
    official = [r for r in info.images if not r.startswith("vulhub/")]
    return official[0] if official else (info.images[0] if info.images else None)


def image_for(product: str, version: str) -> str:
    info = target_select.load_products()[product]
    if info.kind == "recipe":
        assert info.recipe is not None
        return target_select.recipe_image(info.recipe, version)
    repo = version_repo(product) or ""
    return f"{repo.removeprefix('library/')}:{version}"


def version_plan(tp: TargetPlan, image: str) -> TargetPlan:
    """The CVE's target with only the version changed."""
    if tp.entry is None:
        raise NotReadyError(f"{tp.cve_id}: no catalog entry")
    if tp.variant_by == "build_arg":  # a recipe: the version is a build argument
        recipe = image.split("/", 1)[1].split(":", 1)[0]
        env = target_builder.recipe_env(recipe, service=tp.entry.service or "target", image=image)
        return tp.model_copy(update={"env": env, "variants": {"vulnerable": image}})
    if tp.env is not None and "Dockerfile" in tp.env.files:
        files = dict(tp.env.files)
        files["Dockerfile"] = _FROM.sub(lambda m: m.group(1) + image, files["Dockerfile"], count=1)
        env = tp.env.model_copy(update={"files": files, "base_images": [image]})
        return tp.model_copy(update={"env": env, "variants": {"vulnerable": image}})
    if tp.env is not None:
        # An image-only environment keeps its compose (the service's command, environment,
        # helpers); only the service that runs the vulnerable image gets the other release.
        old = tp.variants.get("vulnerable")
        compose = copy.deepcopy(tp.env.compose)
        swapped = 0
        for svc in (compose.get("services") or {}).values():
            if isinstance(svc, dict) and svc.get("image") == old:
                svc["image"] = image
                swapped += 1
        if swapped:
            env = tp.env.model_copy(update={"compose": compose, "base_images": [image]})
            return tp.model_copy(update={"env": env, "variants": {"vulnerable": image}})
    return tp.model_copy(update={"env": None, "variants": {"vulnerable": image}})


def with_requests(tp: TargetPlan, requests: list[dict[str, Any]]) -> TargetPlan:
    assert tp.entry is not None
    verifier = tp.entry.verifier.model_copy(update={"requests": requests})
    return tp.model_copy(update={"entry": tp.entry.model_copy(update={"verifier": verifier})})


RunPoint = Callable[[TargetPlan], tuple[ExploitOutcome, str]]


def run(
    ctx: CveContext,
    tp: TargetPlan,
    available: list[str],
    run_point: RunPoint,
    *,
    cap: int = 12,
    only: Literal["all", "verifier"] = "all",
    progress: Callable[[str], None] = lambda _: None,
) -> sweep.SweepResult:
    if tp.entry is None or not tp.verifiable:
        raise NotReadyError(f"{tp.cve_id}: no verifier in the catalog, nothing to sweep with")
    product = tp.choice.product or ctx.primary_product or ""
    own = ctx.ranges_for(product)
    related = sweep.related_ranges(ctx, product)
    versions = sweep.pick_versions(available, own, related, cap=cap)
    if not versions:
        raise NotReadyError(f"no released version of {product} falls in the advisory's ranges")
    sets: list[tuple[str, list[dict[str, Any]]]] = [("verifier", tp.entry.verifier.requests)]
    if only == "all":
        sets += [(v.name, v.requests) for v in tp.entry.verifier.variants]
    points: list[sweep.Point] = []
    total = len(versions) * len(sets)
    for v in versions:
        image = image_for(product, v)
        for name, requests in sets:
            says = sweep.advisory_says(v, own, related)
            progress(f"[{len(points) + 1}/{total}] {image} · {name} (advisory: {says})")
            point = sweep.Point(version=v, image=image, request=name, advisory=says)
            try:
                outcome, run_id = run_point(with_requests(version_plan(tp, image), requests))
                point = point.model_copy(update={"outcome": outcome, "run_id": run_id})
            except PyreError as exc:
                point = point.model_copy(update={"error": str(exc)[:300]})
            progress(
                f"    → {point.outcome.value if point.outcome else 'error: ' + str(point.error)}"
            )
            points.append(point)
    result = sweep.SweepResult(
        cve_id=ctx.cve_id,
        product=product,
        ranges=[r.describe() for r in own],
        related={cve: [r.describe() for r in rs] for cve, rs in related.items()},
        versions=versions,
        requests=[n for n, _ in sets],
        points=points,
    )
    result.findings = sweep.compare(ctx, product, points, own)
    result.summary = sweep.summarize(result)
    return result


def sweep_cve(
    cve_id: str,
    fetcher: net.Fetcher,
    run_point: RunPoint,
    *,
    cap: int = 12,
    only: Literal["all", "verifier"] = "all",
    progress: Callable[[str], None] = lambda _: None,
) -> sweep.SweepResult:
    """The whole sweep for a CVE: its context, target plan, released versions, then `run`."""
    ctx = context.gather(cve_id, fetcher)
    plan = target_builder.plan(ctx.cve_id, fetcher, ctx=ctx)
    if plan.status != "ready":
        raise PyreError(f"target plan not ready: {'; '.join(plan.problems)}")
    product = plan.choice.product or ctx.primary_product or ""
    repo = version_repo(product)
    if repo is None:
        raise PyreError(f"no version source for {product}")
    available = target_select.RegistryVersions(fetcher).versions(repo)
    return run(ctx, plan, available, run_point, cap=cap, only=only, progress=progress)


def make_run_point(shell: Shell, raw_root: Path) -> RunPoint:
    rv = make_run_variant(shell, raw_root)

    def run_point(tp: TargetPlan) -> tuple[ExploitOutcome, str]:
        return rv(tp, "vulnerable")

    return run_point
