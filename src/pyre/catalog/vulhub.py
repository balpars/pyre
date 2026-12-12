"""Vulhub index — CANDIDATE source of ready-made vulnerable environments.

The repo is not cloned. Vulhub directories have exploit commands in their READMEs
and some contain PoC scripts; PYRE does not download them. Only:
  1. the file TREE from GitHub (paths only) — for the CVE → directory index;
  2. when an environment is requested, the environment files on the allowlist
     (docker-compose, Dockerfile, configuration) — from a raw URL pinned to a commit;
  3. the files the environment itself references: what its
     compose mounts into a service or its Dockerfile copies into the image — the target app's own
     `index.php`, `entrypoint.sh`, `www/`. They run only inside the target, in the lab. Names
     that suggest a PoC/exploit/payload/shell/README are still refused, and so are binary files
     (environment files are kept as text).

Vulhub does NOT DECIDE the target: `target_select` decides which version to use
by looking at the CVE data; if the Vulhub environment's version is not in the
affected range, the environment is rejected.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .. import net

REPO = "vulhub/vulhub"
COMMIT_URL = f"https://api.github.com/repos/{REPO}/commits/master"
TREE_URL = f"https://api.github.com/repos/{REPO}/git/trees/{{sha}}?recursive=1"
RAW_URL = f"https://raw.githubusercontent.com/{REPO}/{{sha}}/{{path}}"

_CVE_IN_NAME = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Only files that SET UP the environment. Scripts, READMEs and binaries are not downloaded.
_ALLOWED = re.compile(
    r"^(docker-compose\.ya?ml|Dockerfile(?:\.[\w-]+)?|"
    r"[\w.-]+\.(?:conf|cnf|ini|xml|properties|ya?ml|json|env|sql|txt))$",
    re.IGNORECASE,
)
_DENIED = re.compile(r"poc|exploit|payload|shell|readme", re.IGNORECASE)
_MAX_REFERENCED_CHARS = 512 * 1024
# Pictures for the README beside an environment mounted whole: never needed by the service.
_SCREENSHOT = re.compile(r"\.(png|jpe?g|gif|svg)$", re.IGNORECASE)


class VulhubIndex(BaseModel):
    commit: str
    envs: dict[str, list[str]] = Field(default_factory=dict)  # CVE -> [directory]
    files: dict[str, list[str]] = Field(default_factory=dict)  # directory -> [file name]

    def paths_for(self, cve_id: str) -> list[str]:
        return self.envs.get(cve_id.upper(), [])


class ComposeService(BaseModel):
    name: str
    image: str | None = None
    build: bool = False
    ports: list[str] = Field(default_factory=list)
    environment: dict[str, str] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)


class VulhubEnv(BaseModel):
    path: str
    commit: str
    files: dict[str, str] = Field(default_factory=dict)  # allowed file name -> contents
    skipped: list[str] = Field(default_factory=list)  # files not downloaded
    compose: dict[str, Any] = Field(default_factory=dict)
    services: list[ComposeService] = Field(default_factory=list)
    base_images: list[str] = Field(default_factory=list)  # Dockerfile FROM lines
    missing_build_files: list[str] = Field(default_factory=list)

    @property
    def source_ref(self) -> str:
        return f"vulhub@{self.commit[:12]}:{self.path}"


def is_allowed_file(relpath: str) -> bool:
    """Is the relative path allowed? The name must be on the allowlist; no part of
    the path (directories included) may suggest PoC/exploit/README."""
    name = relpath.rsplit("/", 1)[-1]
    return bool(_ALLOWED.match(name)) and not _DENIED.search(relpath)


def build_index(tree: dict[str, Any], commit: str) -> VulhubIndex:
    """Environment directory = a directory containing a docker-compose file.
    `files[directory]` holds the relative paths of ALL files under that directory
    (e.g. `conf/httpd.conf`)."""
    idx = VulhubIndex(commit=commit)
    blobs = [e["path"] for e in tree.get("tree", []) if e.get("type") == "blob"]
    env_dirs = sorted(
        {
            p.rpartition("/")[0]
            for p in blobs
            if p.rpartition("/")[2].lower() in ("docker-compose.yml", "docker-compose.yaml")
            and "/" in p
        }
    )
    for directory in env_dirs:
        prefix = directory + "/"
        idx.files[directory] = sorted(p[len(prefix) :] for p in blobs if p.startswith(prefix))
        for cve in _CVE_IN_NAME.findall(directory.rsplit("/", 1)[-1]):
            idx.envs.setdefault(cve.upper(), []).append(directory)
    return idx


def load_index(fetcher: net.Fetcher) -> VulhubIndex:
    commit = net.get_json(fetcher, COMMIT_URL, source="github_api")["sha"]
    tree = net.get_json(fetcher, TREE_URL.format(sha=commit), source="github_api")
    if tree.get("truncated"):
        raise net.FetchError("Vulhub tree came back truncated, so the index would be incomplete")
    return build_index(tree, commit)


def fetch_env(fetcher: net.Fetcher, index: VulhubIndex, path: str) -> VulhubEnv:
    if path not in index.files:
        raise net.FetchNotFound(f"No such directory in Vulhub: {path}")
    env = VulhubEnv(path=path, commit=index.commit)

    def get(name: str) -> str:
        url = RAW_URL.format(sha=index.commit, path=f"{path}/{name}")
        return fetcher.get_text(url, source="vulhub_raw")

    for name in sorted(index.files[path]):
        if not is_allowed_file(name):
            env.skipped.append(name)
            continue
        env.files[name] = get(name)
    compose_name = next(
        (n for n in env.files if n.lower() in ("docker-compose.yml", "docker-compose.yaml")), None
    )
    if compose_name is None:
        raise net.FetchError(f"{path}: no docker-compose file")
    env.compose = yaml.safe_load(env.files[compose_name]) or {}
    env.services = parse_services(env.compose)
    refs = referenced_paths(env.compose, env.files)
    for name in list(env.skipped):
        if _DENIED.search(name) or not any(_covers(r, name) for r in refs):
            continue
        if "." in refs and _SCREENSHOT.search(name):
            continue  # the README's pictures, not the service's files
        text = get(name)
        if "\x00" in text or "\ufffd" in text or len(text) > _MAX_REFERENCED_CHARS:
            continue  # binary or large: stays skipped
        env.files[name] = text
        env.skipped.remove(name)
    for name, text in env.files.items():
        if name.rsplit("/", 1)[-1].lower().startswith("dockerfile"):
            env.base_images.extend(_from_lines(text))
    env.missing_build_files = [
        r for r in refs if r != "." and not any(_covers(r, n) for n in env.files)
    ]
    if "." in refs:  # the whole directory is mounted: every file it needs must be there
        env.missing_build_files += [
            n for n in env.skipped if not _DENIED.search(n) and not _SCREENSHOT.search(n)
        ]
    return env


def referenced_paths(compose: dict[str, Any], files: dict[str, str]) -> list[str]:
    """Paths (relative to the environment) its compose mounts into a service (bind sources,
    `env_file`) or its Dockerfiles COPY/ADD from the build context."""
    refs = set(mount_sources(compose))
    for name, text in files.items():
        if name.rsplit("/", 1)[-1].lower().startswith("dockerfile"):
            prefix = name.rpartition("/")[0]
            refs.update(_norm(f"{prefix}/{src}" if prefix else src) for src in _copied_files(text))
    return sorted(r for r in refs if r and ".." not in r.split("/"))


def mount_sources(compose: dict[str, Any]) -> list[str]:
    """Relative bind-mount sources and `env_file`s of every service (named volumes left out)."""
    out: list[str] = []
    for svc in (compose.get("services") or {}).values():
        svc = svc or {}
        srcs = [
            v.get("source", "") if isinstance(v, dict) else str(v).split(":", 1)[0]
            for v in svc.get("volumes") or []
            if not isinstance(v, dict) or v.get("type", "bind") == "bind"
        ]
        env_file = svc.get("env_file") or []
        srcs += [env_file] if isinstance(env_file, str) else [str(e) for e in env_file]
        out += [_norm(s) for s in srcs if s.startswith(".")]
    return sorted({s for s in out if s})


def _norm(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    path = path.rstrip("/")
    while path.endswith("/."):
        path = path[:-2]
    return path or "."


def _covers(ref: str, name: str) -> bool:
    """Does the reference (a file, a directory or a glob) take in the environment file `name`?
    `.` is the environment directory itself (`.:/app`): it takes in every file."""
    return ref == "." or name == ref or name.startswith(ref + "/") or fnmatch.fnmatchcase(name, ref)


def parse_services(compose: dict[str, Any]) -> list[ComposeService]:
    out = []
    for name, svc in (compose.get("services") or {}).items():
        svc = svc or {}
        env = svc.get("environment") or {}
        if isinstance(env, list):
            env = dict(e.split("=", 1) if "=" in e else (e, "") for e in env)
        out.append(
            ComposeService(
                name=name,
                image=svc.get("image"),
                build="build" in svc,
                ports=[str(p) for p in svc.get("ports") or []],
                environment={str(k): str(v) for k, v in env.items()},
                raw=svc,
            )
        )
    return out


def _from_lines(dockerfile: str) -> list[str]:
    out = []
    for line in dockerfile.splitlines():
        m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.IGNORECASE)
        if m:
            out.append(m.group(1))
    return out


def _copied_files(dockerfile: str) -> list[str]:
    """Paths COPY/ADD take from the build context (not `--from` another stage, not URLs)."""
    out = []
    for line in dockerfile.splitlines():
        m = re.match(r"\s*(?:COPY|ADD)\s+((?:--\S+\s+)*)(.+)", line, re.IGNORECASE)
        if not m or "--from" in m.group(1):
            continue
        parts = m.group(2).split()
        if parts and parts[0].startswith("["):  # JSON form: ["src", "dest"]
            parts = [p.strip('[]",') for p in parts]
        for src in parts[:-1]:
            if "://" not in src and src:
                out.append(_norm(src))
    return out


def image_version(image: str) -> tuple[str, str | None]:
    """'vulhub/httpd:2.4.49' -> ('vulhub/httpd', '2.4.49')."""
    repo, sep, tag = image.rpartition(":")
    if not sep or "/" in tag:
        return image, None
    return repo, tag
