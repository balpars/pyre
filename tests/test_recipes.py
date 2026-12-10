"""Recipe targets: the build context, per-variant build arguments, and the React2Shell verifier."""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import ClassVar

import pytest

from pyre import target_builder, target_select
from pyre.lab import verify_run
from pyre.lab.verifier_request import BOUNDARY


def _plan() -> target_builder.TargetPlan:
    entry = target_builder.load_catalog_entry("CVE-2025-55182")
    assert entry is not None
    choice = target_select.TargetChoice(
        cve_id="CVE-2025-55182",
        product="vercel:next.js",
        product_kind="recipe",
        status="ok",
        recipe="nextjs-app",
    )
    vuln, fixed = "pyre-recipe/nextjs-app:16.0.6", "pyre-recipe/nextjs-app:16.0.7"
    return target_builder.TargetPlan(
        cve_id="CVE-2025-55182",
        status="ready",
        choice=choice,
        entry=entry,
        env=target_builder.recipe_env("nextjs-app", service=entry.service or "", image=vuln),
        variants={"vulnerable": vuln, "patched": fixed},
        config_source="recipe:nextjs-app",
        variant_by="build_arg",
    )


def test_recipe_env_is_the_build_context() -> None:
    env = _plan().env
    assert env is not None
    assert {"Dockerfile", "package.json", "app/page.js", "app/layout.js"} <= set(env.files)
    assert env.base_images == ["node:22.21.1-bookworm-slim"]
    assert '"use server"' in env.files["app/page.js"]  # one Server Function, like real apps


def test_older_next_majors_build_from_the_same_recipe() -> None:
    # 13 needs Server Functions turned on; 12 has no App Router, so it builds the Pages Router
    # copy of the same pages (CVE-2025-29927's fixed 12.3.5 and 13.5.9 releases).
    env = _plan().env
    assert env is not None
    docker = env.files["Dockerfile"]
    assert "12.*)" in docker and "13.*)" in docker
    assert "serverActions: true" in env.files["next13.config.mjs"]
    assert {"pages-router/middleware.js", "pages-router/pages/protected.js"} <= set(env.files)
    assert "/pyre-canary/canary.txt" in env.files["pages-router/pages/protected.js"]


def test_each_variant_builds_its_own_next_version() -> None:
    tp = _plan()
    res = target_builder.render_compose(tp, "patched", network="pyre-x", run_id="r1")
    svc = res.compose["services"]["nextjs"]
    assert svc["build"]["args"] == {"PYRE_VARIANT": "patched", "PYRE_VERSION": "16.0.7"}
    assert svc["image"] == "pyre-recipe/nextjs-app:16.0.7"
    assert "ports" not in svc


def test_react2shell_verifier_is_one_server_function_post_reading_the_canary() -> None:
    [req] = verify_run.verifier_requests(_plan())
    assert req["method"] == "POST" and req["headers"] == {"Next-Action": "x"}
    parts = {p["name"]: p["value"] for p in req["multipart"]}
    prefix = json.loads(parts["0"])["_response"]["_prefix"]
    assert "execSync('cat /pyre-canary/canary.txt')" in prefix and "{canary}" not in prefix
    assert prefix.count("execSync") == 1  # one harmless command, nothing else


class _Capture(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, dict[str, str], bytes]]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Capture.seen.append((self.path, dict(self.headers), body))
        self.send_response(500)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_a: object) -> None:
        pass


def test_verifier_script_sends_headers_and_multipart_parts(tmp_path: Path) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reqs = verify_run.verifier_requests(_plan())
        script = Path(verify_run.__file__).with_name("verifier_request.py")
        out = subprocess.run(
            [sys.executable, "-I", str(script), "127.0.0.1", str(server.server_address[1]),
             json.dumps(reqs)],
            capture_output=True, text=True, timeout=30, check=True,
        )  # fmt: skip
    finally:
        server.shutdown()
    assert out.stdout.strip() == "POST -> 500 (0 bytes)"  # status and size only, never the body
    [(path, headers, body)] = _Capture.seen
    assert path == "/" and headers["Next-Action"] == "x"
    assert headers["Content-Type"] == f"multipart/form-data; boundary={BOUNDARY}"
    text = body.decode()
    assert 'name="0"' in text and 'name="1"' in text and text.endswith(f"--{BOUNDARY}--\r\n")


# ---------- php2shell: PHP inside Apache, from the official -apache images ----------


def test_php2shell_entry_builds_php_in_apache_from_a_recipe() -> None:
    entry = target_builder.load_catalog_entry("CVE-2026-109618")
    assert entry is not None and entry.recipe is not None
    assert (entry.recipe.recipe, entry.recipe.package, entry.recipe.flavor) == (
        "php-apache",
        "library/php",
        "-apache",
    )
    products = target_builder._with_recipe(target_select.load_products(), ["php:php"], entry.recipe)
    php = products["php:php"]
    assert php.kind == "recipe" and php.mitigated
    assert php.version_source == "docker:library/php#-apache"
    # other products keep their images (CVE-2019-11043 still uses Vulhub's php-fpm)
    assert target_select.load_products()["php:php"].kind == "service"


def test_php_apache_recipe_mitigates_with_admin_settings() -> None:
    env = target_builder.recipe_env(
        "php-apache", service="web", image="pyre-recipe/php-apache:8.5.11"
    )
    docker = env.files["Dockerfile"]
    assert "FROM php:${PYRE_VERSION}-apache" in docker
    assert 'PYRE_VARIANT" = "mitigated"' in docker
    mitigation = env.files["mitigation.conf"]
    # php_admin_*: the application cannot override the mitigation with ini_set()
    assert "php_admin_value memory_limit -1" in mitigation
    assert "php_admin_flag session.upload_progress.enabled off" in mitigation


# ---------- GitLab (demo, 2026-12-07) ----------


def test_gitlab_22205_verifier_is_one_djvu_upload_with_consistent_lengths() -> None:
    entry = target_builder.load_catalog_entry("CVE-2021-22205")
    assert entry is not None and entry.images == ["vulhub/gitlab", "sameersbn/gitlab"]
    sign_in, req = entry.verifier.requests
    assert sign_in["method"] == "GET" and sign_in["capture"]["name"] == "csrf"
    assert req["headers"] == {"X-CSRF-Token": "{csrf}"}
    [part] = req["multipart"]
    assert (part["filename"], part["content_type"]) == ("pyre.jpg", "image/jpeg")
    body = part["value"].encode()
    cmd = body[body.index(b"qx{") + 3 : body.index(b"}")]
    assert cmd == b"cat /pyre-canary/canary.txt"  # harmless: reads only PYRE's canary
    assert int.from_bytes(body[8:12], "big") == len(cmd) + 0x55
    ant = body.index(b"ANTa") + 4
    assert int.from_bytes(body[ant : ant + 4], "big") == len(cmd) + 0x2F


def test_gitlab_85706_canary_sits_behind_a_malformed_escape() -> None:
    entry = target_builder.load_catalog_entry("CVE-2026-85706")
    assert entry is not None
    [canary] = entry.canaries
    assert canary.content.startswith("pyre=%{canary}")
    [req] = entry.verifier.requests
    assert {"name": "file.path", "value": "{canary}"} in req["form"]


def test_php2shell_target_runs_the_page_the_public_exploit_was_calibrated_with() -> None:
    entry = target_builder.load_catalog_entry("CVE-2026-109618")
    assert entry is not None and entry.recipe is not None
    assert entry.recipe.args == {"PYRE_PAGE": "ok"}
    env = target_builder.recipe_env(
        "php-apache", service="web", image="x:1", args=entry.recipe.args
    )
    assert env.compose["services"]["web"]["build"]["args"]["PYRE_PAGE"] == "ok"
    assert env.files["pages/ok.php"].strip() == '<?php echo "OK\\n"; ?>'
    with pytest.raises(ValueError, match="not allowed"):
        target_builder.RecipeOverride(
            recipe="php-apache", registry="docker", package="p", args={"PYRE_VARIANT": "x"}
        )
