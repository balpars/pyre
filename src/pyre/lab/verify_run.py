"""Catalog verifier in the lab: the real `RunVariant` behind `verify.verify()`.

For each variant (vulnerable, patched, mitigated) a FRESH target is detonated with PYRE's own
verifier request as the PoC (ref `verifier:<cve>`), sensors on, through the normal lifecycle.
The exploit check judges each run from target-side telemetry; the response text is never read.
The instance a verifier touched is torn down with its run; the sample under test always gets
its own fresh target.

Results are cached per (image digests, catalog entry) under `<store>/_verify/`, so a target is
verified once and re-verified only when an image or the catalog entry changes.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import corpus, verify
from ..artifacts import PoC, Target
from ..checks import check_exploit
from ..errors import NotReadyError
from ..events import EventSink, NullSink, ProgressNote
from ..models import ExploitOutcome
from ..runstore import new_run_id
from ..target_builder import TargetPlan
from .docker_runner import DockerRunner, PocPayload
from .shell import Shell

VERIFY_METHOD = "catalog-verifier"
VERIFY_DIR = "_verify"
_SCRIPT = Path(__file__).with_name("verifier_request.py")
_METHODS = ("GET", "HEAD", "POST")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_PART_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# The script sets these itself; the catalog must not.
_RESERVED_HEADERS = {
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "cookie",
}
_MAX_VALUE = 4096
_CAPTURE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
# A multipart part's filename or content type: no quotes, no line breaks.
_PART_EXTRA = re.compile(r"^[A-Za-z0-9_.+/-]{1,64}$")


def verifier_requests(tp: TargetPlan) -> list[dict[str, Any]]:
    """The catalog's verifier requests with `{canary}` filled in; validated.

    A request is `{method, path}` plus, for requests that carry data (e.g. an
    RCE verifier that runs a harmless command), optional `headers` and either `multipart` parts
    (`[{name, value}]`, sent as multipart/form-data with a fixed boundary) or `form` fields (the
    same shape, sent as application/x-www-form-urlencoded). A multipart part may also carry a
    `filename` and a `content_type` (a file upload). The requests run as one session (cookies kept);
    a request may `capture: {name, pattern}` one value from its response body (a regex with one
    group, e.g. a CSRF token) for later requests to use as `{name}`."""
    if tp.entry is None or tp.entry.verifier.status != "defined":
        raise NotReadyError(f"{tp.cve_id}: no verifier defined in the catalog")
    canary = next((c.path for c in tp.entry.canaries if c.kind == "file"), "")
    out: list[dict[str, Any]] = []
    for i, req in enumerate(tp.entry.verifier.requests):
        where = f"{tp.cve_id}: verifier request {i}"
        method = str(req.get("method", "GET")).upper()
        path = str(req.get("path", ""))
        if method not in _METHODS:
            raise NotReadyError(f"{where}: method {method!r} not allowed")
        if not path.startswith("/") or any(c in path for c in "\r\n "):
            raise NotReadyError(f"{where}: invalid path {path!r}")
        item: dict[str, Any] = {"method": method, "path": path.replace("{canary}", canary)}
        headers = req.get("headers") or {}
        if not isinstance(headers, dict):
            raise NotReadyError(f"{where}: headers must be a mapping")
        for name, value in headers.items():
            value = str(value)
            if not _HEADER_NAME.match(str(name)) or str(name).lower() in _RESERVED_HEADERS:
                raise NotReadyError(f"{where}: header {name!r} not allowed")
            if any(c in value for c in "\r\n") or len(value) > _MAX_VALUE:
                raise NotReadyError(f"{where}: invalid value for header {name!r}")
        if headers:
            item["headers"] = {str(k): str(v) for k, v in headers.items()}
        bodies = [k for k in ("multipart", "form") if req.get(k)]
        if len(bodies) > 1:
            raise NotReadyError(f"{where}: multipart and form cannot be combined")
        if bodies and method != "POST":
            raise NotReadyError(f"{where}: {bodies[0]} needs POST")
        if method == "POST" and not bodies:
            raise NotReadyError(f"{where}: POST needs multipart parts or form fields")
        for kind in bodies:
            out_parts = []
            for part in req[kind]:
                name, value = str(part.get("name", "")), str(part.get("value", ""))
                if not _PART_NAME.match(name) or len(value) > _MAX_VALUE:
                    raise NotReadyError(f"{where}: invalid {kind} field {name!r}")
                item_part = {"name": name, "value": value.replace("{canary}", canary)}
                for extra in ("filename", "content_type"):
                    text = str(part.get(extra) or "")
                    if not text:
                        continue
                    if kind != "multipart" or not _PART_EXTRA.match(text):
                        raise NotReadyError(f"{where}: invalid {extra} {text!r} in {name!r}")
                    item_part[extra] = text
                out_parts.append(item_part)
            item[kind] = out_parts
        if req.get("capture") is not None:
            item["capture"] = _capture(req["capture"], where)
        out.append(item)
    if not out:
        raise NotReadyError(f"{tp.cve_id}: the verifier has no requests")
    return out


def _capture(spec: Any, where: str) -> dict[str, str]:
    if not isinstance(spec, dict):
        raise NotReadyError(f"{where}: capture must be a mapping")
    name, pattern = str(spec.get("name", "")), str(spec.get("pattern", ""))
    if not _CAPTURE_NAME.match(name) or name == "canary":
        raise NotReadyError(f"{where}: invalid capture name {name!r}")
    try:
        groups = re.compile(pattern).groups if 0 < len(pattern) <= 256 else -1
    except re.error:
        groups = -1
    if groups != 1:
        raise NotReadyError(f"{where}: capture pattern needs exactly one group")
    return {"name": name, "pattern": pattern}


def verifier_payload(tp: TargetPlan) -> PocPayload:
    """PYRE's verifier requests, or the corpus sample the catalog names as the verifier."""
    name = tp.entry.verifier.sample if tp.entry is not None else ""
    if name:
        sample = corpus.get_sample(tp.cve_id, name)
        return PocPayload(
            ref=sample.ref,
            files=sample.files(),
            argv=tuple(sample.argv({})),
            timeout_s=sample.timeout_s,
        )
    return PocPayload(
        ref=f"verifier:{tp.cve_id.lower()}",
        files={_SCRIPT.name: _SCRIPT.read_text(encoding="utf-8")},
        argv=(
            "python3",
            _SCRIPT.name,
            "{TARGET_HOST}",
            "{TARGET_PORT}",
            json.dumps(verifier_requests(tp)),
        ),
        timeout_s=60.0,
    )


def make_run_variant(
    shell: Shell,
    raw_root: Path,
    *,
    runner_factory: Callable[..., DockerRunner] = DockerRunner,
    sink: EventSink | None = None,
) -> verify.RunVariant:
    """`(plan, variant) -> (Works outcome, run id)`: one fresh, fully sensed verifier detonation."""

    def run_variant(tp: TargetPlan, variant: str) -> tuple[ExploitOutcome, str]:
        payload = verifier_payload(tp)
        run_id = new_run_id(f"verify-{tp.cve_id}-{variant}")
        if sink is not None:
            text = f"Checking the {variant} target with PYRE's own request (once per target)"
            sink.emit(ProgressNote(run_id=run_id, text=text))
        poc = PoC(cve_id=tp.cve_id, ref=payload.ref, language="python")
        # The verifier run measures Works itself, so the exploit check must not short-circuit
        # on "target not verified" here.
        target = Target(
            cve_id=tp.cve_id,
            kind="docker",
            ref=f"{tp.variants.get(variant, '?')} ({variant})",
            verified_vulnerable=True,
            verify_method="verifier-run",
        )
        runner = runner_factory(shell, tp, variant=variant, raw_root=raw_root, payload=payload)
        result = runner.detonate(poc, target, run_id=run_id, sink=sink or NullSink())
        return check_exploit(result.observation, target).outcome, run_id

    return run_variant


def image_digests(shell: Shell, tp: TargetPlan) -> dict[str, str]:
    """Local image ids of the variants' images; images not pulled yet are left out."""
    out: dict[str, str] = {}
    for image in sorted(set(tp.variants.values())):
        res = shell.run(["docker", "image", "inspect", "-f", "{{.Id}}", image], timeout=30)
        if res.ok and res.stdout.strip():
            out[image] = res.stdout.strip()
    return out


def verify_cached(
    tp: TargetPlan,
    shell: Shell,
    store_root: Path,
    *,
    run_variant: verify.RunVariant | None = None,
    digests: dict[str, str] | None = None,
    sink: EventSink | None = None,
) -> verify.VerificationResult:
    """Verification from the cache, or run it now and cache a definite result."""
    if not tp.verifiable:
        return verify.verify(tp, _never)  # → unverified, nothing runs
    cache_dir = store_root / VERIFY_DIR
    measured = digests is None
    if digests is None:
        digests = image_digests(shell, tp)
    cached = _cache_file(cache_dir, tp, digests)
    if cached.is_file():
        return verify.VerificationResult.model_validate_json(cached.read_text(encoding="utf-8"))
    result = verify.verify(tp, run_variant or make_run_variant(shell, cache_dir, sink=sink), digests=digests)
    if result.status in ("verified", "contradicted"):  # UNKNOWN runs are retried next time
        if measured:  # the runs pulled any missing image: key on what was actually verified
            digests = image_digests(shell, tp)
            result = result.model_copy(update={"cache_key": verify.cache_key(tp, digests)})
            cached = _cache_file(cache_dir, tp, digests)
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return result


def _cache_file(cache_dir: Path, tp: TargetPlan, digests: dict[str, str]) -> Path:
    return cache_dir / f"{tp.cve_id.lower()}-{verify.cache_key(tp, digests)}.json"


def _never(tp: TargetPlan, variant: str) -> tuple[ExploitOutcome, str]:
    raise AssertionError("verify() ran a variant without a defined verifier")
