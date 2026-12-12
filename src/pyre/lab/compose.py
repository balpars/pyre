"""Compose rewriter — turns a Vulhub environment into a lab-ready target (pure function).

Does not touch Docker; takes a YAML dict and environment files, returns new ones.
Compose's merge/override semantics are not relied on: the output is a single, complete file.

What it does:
  - every service is kept (the target and its helpers: a database, a broker); ports and
    `expose` are removed (nothing published)
  - with more than one service, each gets a fixed address on the lab network and every service
    name, `container_name`, `hostname` and `links` alias goes into every service's /etc/hosts
    (`extra_hosts`): lab containers resolve DNS at the gateway's sinkhole, not Docker's own DNS
  - debug agents such as JDWP are stripped from environment variables
  - image by variant, in the service that runs the vulnerable image (not always the attacked
    one: nginx in front of a vulnerable php-fpm): vulnerable (environment as is), patched (the
    Dockerfile's FROM is switched to the patched image, or the image is replaced), mitigation
    (base image, without Vulhub's configuration changes)
  - platform linux/amd64, lab network (as an external network), `pyre.*` labels
  - `swap_images=False` (testbed apps): the variant is chosen by a build argument the
    caller already set, so the environment is kept as is for every variant
Rejected (LabComposeError): privileged, host network/PID, docker.sock,
absolute or `..`-containing bind mounts, cap_add.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..catalog import vulhub
from ..errors import PyreError

Variant = Literal["vulnerable", "patched", "mitigated"]

_JDWP = re.compile(r"-(?:agentlib:jdwp|Xrunjdwp|Xdebug)\S*")
_DEBUG_ENV_KEYS = ("JAVA_OPTS", "JAVA_TOOL_OPTIONS", "CATALINA_OPTS", "SOLR_OPTS", "ES_JAVA_OPTS")
_FORBIDDEN_KEYS = ("privileged", "cap_add", "devices", "pid", "ipc", "userns_mode")


class LabComposeError(PyreError):
    """The environment cannot run safely in the lab (e.g. privileged, host bind mount)."""


# With several services, addresses are fixed from here up in the run's /24; Docker hands out
# the others (gateway .2, probe, researcher box) from the bottom.
FIRST_FIXED_HOST = 200
_DROP_KEYS = ("ports", "expose", "network_mode", "networks", "container_name", "restart", "links")


class RewriteResult(BaseModel):
    compose: dict[str, Any]
    files: dict[str, str] = Field(default_factory=dict)  # build context (Dockerfile included)
    service: str  # the attacked service
    dependencies: list[str] = Field(default_factory=list)  # the other services, kept beside it
    addresses: dict[str, str] = Field(default_factory=dict)  # service -> fixed IP (multi-service)
    notes: list[str] = Field(default_factory=list)


def rewrite(
    compose: dict[str, Any],
    files: dict[str, str],
    *,
    variant: Variant,
    service: str | None,
    vulnerable_image: str,
    variant_image: str,
    network: str,
    labels: dict[str, str],
    swap_images: bool = True,
    subnet: str | None = None,
) -> RewriteResult:
    services: dict[str, Any] = compose.get("services") or {}
    if not services:
        raise LabComposeError("no services in compose")
    name = service or (next(iter(services)) if len(services) == 1 else None)
    if name is None or name not in services:
        raise LabComposeError(
            f"target service unclear: {', '.join(services)} (set `service` in the catalog)"
        )
    multi = len(services) > 1
    if multi and subnet is None:
        raise LabComposeError("several services need the lab network's subnet (fixed addresses)")
    out_files = dict(files)
    notes: list[str] = []
    svcs: dict[str, dict[str, Any]] = {}
    for sname, raw in services.items():
        svc: dict[str, Any] = copy.deepcopy(raw or {})
        for key in _FORBIDDEN_KEYS:
            if svc.get(key):
                raise LabComposeError(f"setting not allowed in service '{sname}': {key}")
        if str(svc.get("network_mode", "")).startswith(("host", "container:")):
            raise LabComposeError(f"service '{sname}' wants the host network (network_mode)")
        _check_volumes(svc.get("volumes") or [])
        _strip_debug(svc, notes)
        svcs[sname] = svc

    if swap_images and variant != "vulnerable":
        holder = _image_holder(svcs, out_files, vulnerable_image) or name
        svc = svcs[holder]
        if holder != name:
            notes.append(f"{variant}: the vulnerable image runs in '{holder}', behind '{name}'")
        if variant == "patched":
            _swap_image(svc, out_files, vulnerable_image, variant_image, notes)
        else:  # mitigated: base image, without Vulhub's build changes
            if "build" in svc:
                svc.pop("build")
                notes.append("mitigation: Dockerfile changes not applied (default configuration)")
            svc["image"] = variant_image
            if not any("build" in s for s in svcs.values()):
                out_files = {
                    k: v for k, v in out_files.items() if not k.lower().startswith("dockerfile")
                }

    addresses = _addresses(list(svcs), name, subnet) if multi else {}
    hosts = _host_entries(svcs, addresses)
    for sname, svc in svcs.items():
        for key in _DROP_KEYS:
            svc.pop(key, None)
        if not multi:
            svc.pop("depends_on", None)
        svc["platform"] = "linux/amd64"
        if multi:
            svc["networks"] = {network: {"ipv4_address": addresses[sname]}}
            own = svc.get("extra_hosts") or []
            own = [f"{k}:{v}" for k, v in own.items()] if isinstance(own, dict) else list(own)
            svc["extra_hosts"] = [*own, *hosts]
        else:
            svc["networks"] = [network]
        existing = svc.get("labels") or {}
        if isinstance(existing, list):
            existing = dict(x.split("=", 1) if "=" in x else (x, "") for x in existing)
        role = {} if sname == name else {"pyre.role": "dependency", "pyre.service": sname}
        svc["labels"] = {**existing, **labels, **role, "pyre.variant": variant}

    deps = [s for s in svcs if s != name]
    if deps:
        notes.append(f"'{name}' runs with {', '.join(deps)} (fixed addresses, /etc/hosts names)")
    out: dict[str, Any] = {
        "services": svcs,
        "networks": {network: {"external": True}},
    }
    if compose.get("volumes"):
        out["volumes"] = copy.deepcopy(compose["volumes"])
    return RewriteResult(
        compose=out,
        files=out_files,
        service=name,
        dependencies=deps,
        addresses=addresses,
        notes=notes,
    )


def missing_files(compose: dict[str, Any], files: dict[str, str]) -> list[str]:
    """Relative bind-mount sources and `env_file`s that are not among the environment's files
    (Docker would mount an empty directory in their place)."""
    return [
        src
        for src in vulhub.mount_sources(compose)
        if src != "." and src not in files and not any(k.startswith(src + "/") for k in files)
    ]


def _image_holder(svcs: dict[str, dict[str, Any]], files: dict[str, str], image: str) -> str | None:
    """The service that runs `image`: directly, or as its Dockerfile's base."""
    for sname, svc in svcs.items():
        if svc.get("image") == image and "build" not in svc:
            return sname
    for sname, svc in svcs.items():
        build = svc.get("build")
        if build is None:
            continue
        ctx = build if isinstance(build, str) else str(build.get("context", "."))
        prefix = ctx.removeprefix("./").strip("/")
        prefix = "" if prefix == "." else prefix
        dockerfile = (
            "Dockerfile" if isinstance(build, str) else build.get("dockerfile", "Dockerfile")
        )
        text = files.get(f"{prefix}/{dockerfile}" if prefix else dockerfile, "")
        if re.search(rf"^\s*FROM\s+(?:--platform=\S+\s+)?{re.escape(image)}(\s|$)", text,
                     re.IGNORECASE | re.MULTILINE):  # fmt: skip
            return sname
    return None


def _addresses(names: list[str], target: str, subnet: str | None) -> dict[str, str]:
    net = ipaddress.ip_network(subnet or "")
    order = [target, *(n for n in names if n != target)]
    if FIRST_FIXED_HOST + len(order) >= net.num_addresses - 1:
        raise LabComposeError(f"too many services for the lab subnet: {len(order)}")
    return {n: str(net.network_address + FIRST_FIXED_HOST + i) for i, n in enumerate(order)}


def _host_entries(svcs: dict[str, dict[str, Any]], addresses: dict[str, str]) -> list[str]:
    """`name:ip` for every name a service may be reached by (before those keys are dropped)."""
    if not addresses:
        return []
    names: dict[str, str] = {}
    for sname, svc in svcs.items():
        for alias in (sname, svc.get("container_name"), svc.get("hostname")):
            if alias:
                names.setdefault(str(alias), addresses[sname])
        for link in svc.get("links") or []:
            other, _, alias = str(link).partition(":")
            if other in addresses:
                names.setdefault(alias or other, addresses[other])
    return [f"{n}:{ip}" for n, ip in names.items()]


def _check_volumes(volumes: list[Any]) -> None:
    for v in volumes:
        src = v.get("source", "") if isinstance(v, dict) else str(v).split(":", 1)[0]
        if "docker.sock" in str(v):
            raise LabComposeError("docker.sock cannot be mounted")
        if src.startswith(("/", "~")) or ".." in src.split("/"):
            raise LabComposeError(f"host path cannot be mounted: {src}")


def _strip_debug(svc: dict[str, Any], notes: list[str]) -> None:
    env = svc.get("environment")
    if not env:
        return
    items = (
        env.items()
        if isinstance(env, dict)
        else (tuple(e.split("=", 1)) if "=" in e else (e, "") for e in env)
    )
    cleaned: dict[str, str] = {}
    for k, v in items:
        val = "" if v is None else str(v)
        if k in _DEBUG_ENV_KEYS and _JDWP.search(val):
            val = _JDWP.sub("", val).strip()
            notes.append(f"{k}: debug agent (JDWP) removed")
        cleaned[str(k)] = val
    svc["environment"] = cleaned


def _swap_image(
    svc: dict[str, Any], files: dict[str, str], old: str, new: str, notes: list[str]
) -> None:
    if "build" in svc:
        dockerfiles = [k for k in files if k.lower().startswith("dockerfile")]
        swapped = False
        for df in dockerfiles:
            text = files[df]
            pat = re.compile(
                rf"^(\s*FROM\s+(?:--platform=\S+\s+)?){re.escape(old)}(\s|$)",
                re.IGNORECASE | re.MULTILINE,
            )
            if pat.search(text):
                files[df] = pat.sub(rf"\g<1>{new}\g<2>", text)
                swapped = True
        if not swapped:
            raise LabComposeError(
                f"patched variant: '{old}' not found in the Dockerfile, cannot change FROM"
            )
        notes.append(f"patched: Dockerfile FROM {old} -> {new} (same configuration)")
    else:
        svc["image"] = new
        notes.append(f"patched: image {old} -> {new}")
