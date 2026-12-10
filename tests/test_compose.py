"""Compose rewriter and target plan — pure, without Docker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pyre import net, target_builder
from pyre.errors import NotReadyError
from pyre.lab import compose as compose_mod
from pyre.lab.compose import LabComposeError, rewrite

REC = Path(__file__).parent / "recordings" / "http"


def _rw(compose: dict[str, Any], files: dict[str, str] | None = None, **kw: Any) -> Any:
    args: dict[str, Any] = {
        "variant": "vulnerable",
        "service": None,
        "vulnerable_image": "vulhub/x:1.0",
        "variant_image": "x:1.1",
        "network": "pyre-net",
        "labels": {"pyre.run": "r1"},
    }
    args.update(kw)
    return rewrite(compose, files or {}, **args)


def test_ports_removed_and_lab_network_and_labels_added() -> None:
    r = _rw({"services": {"web": {"image": "vulhub/x:1.0", "ports": ["8080:80"], "expose": [80]}}})
    svc = r.compose["services"]["web"]
    assert "ports" not in svc and "expose" not in svc
    assert svc["networks"] == ["pyre-net"] and svc["platform"] == "linux/amd64"
    assert svc["labels"] == {"pyre.run": "r1", "pyre.variant": "vulnerable"}
    assert r.compose["networks"] == {"pyre-net": {"external": True}}


def test_jdwp_debug_agent_stripped() -> None:
    env = {"JAVA_OPTS": "-Xmx512m -agentlib:jdwp=transport=dt_socket,server=y,address=*:5005"}
    r = _rw(
        {"services": {"s": {"image": "vulhub/x:1.0", "environment": env, "ports": ["5005:5005"]}}}
    )
    assert r.compose["services"]["s"]["environment"]["JAVA_OPTS"] == "-Xmx512m"
    assert any("JDWP" in n for n in r.notes)


@pytest.mark.parametrize(
    "svc",
    [
        {"image": "a", "privileged": True},
        {"image": "a", "network_mode": "host"},
        {"image": "a", "cap_add": ["SYS_ADMIN"]},
        {"image": "a", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
        {"image": "a", "volumes": ["/etc:/host-etc"]},
        {"image": "a", "volumes": ["../secret:/x"]},
        {"image": "a", "pid": "host"},
    ],
)
def test_dangerous_settings_rejected(svc: dict[str, Any]) -> None:
    with pytest.raises(LabComposeError):
        _rw({"services": {"s": svc}})


def test_relative_bind_of_env_file_allowed() -> None:
    r = _rw({"services": {"s": {"image": "a", "volumes": ["./conf/app.conf:/etc/app.conf"]}}})
    assert r.compose["services"]["s"]["volumes"] == ["./conf/app.conf:/etc/app.conf"]


def test_patched_swaps_dockerfile_from_keeping_config() -> None:
    files = {"Dockerfile": "FROM vulhub/x:1.0\nRUN configure-vulnerable\n"}
    r = _rw({"services": {"s": {"build": "."}}}, files, variant="patched")
    assert r.files["Dockerfile"].startswith("FROM x:1.1\n")
    assert "configure-vulnerable" in r.files["Dockerfile"]


def test_patched_without_matching_from_fails_loudly() -> None:
    with pytest.raises(LabComposeError, match="FROM"):
        _rw(
            {"services": {"s": {"build": "."}}}, {"Dockerfile": "FROM other:1\n"}, variant="patched"
        )


def test_mitigated_drops_build_customization() -> None:
    files = {"Dockerfile": "FROM vulhub/x:1.0\nRUN configure-vulnerable\n"}
    r = _rw(
        {"services": {"s": {"build": "."}}},
        files,
        variant="mitigated",
        variant_image="vulhub/x:1.0",
    )
    svc = r.compose["services"]["s"]
    assert "build" not in svc and svc["image"] == "vulhub/x:1.0"
    assert "Dockerfile" not in r.files


def test_ambiguous_service_requires_catalog_choice() -> None:
    compose = {"services": {"a": {"image": "a"}, "b": {"image": "b"}}}
    with pytest.raises(LabComposeError, match="unclear"):
        _rw(compose)
    assert _rw(compose, service="b", subnet="10.89.3.0/24").service == "b"
    with pytest.raises(LabComposeError, match="subnet"):
        _rw(compose, service="b")


NGINX_PHP = {
    "services": {
        "nginx": {
            "image": "nginx:1",
            "ports": ["8080:80"],
            "volumes": ["./default.conf:/etc/nginx/conf.d/default.conf"],
            "depends_on": ["php"],
            "container_name": "front",
        },
        "php": {
            "image": "vulhub/php:7.2.10-fpm",
            "restart": "always",
            "links": ["nginx:web"],
            "environment": {"JAVA_OPTS": "-agentlib:jdwp=transport=dt_socket"},
        },
    }
}


def test_multi_service_keeps_every_service_with_fixed_addresses_and_names() -> None:
    r = _rw(
        NGINX_PHP,
        {"default.conf": "x"},
        service="nginx",
        vulnerable_image="vulhub/php:7.2.10-fpm",
        subnet="10.89.3.0/24",
        labels={"pyre.run": "r1", "pyre.role": "target"},
    )
    assert r.service == "nginx" and r.dependencies == ["php"]
    assert r.addresses == {"nginx": "10.89.3.200", "php": "10.89.3.201"}
    nginx, php = r.compose["services"]["nginx"], r.compose["services"]["php"]
    assert nginx["networks"] == {"pyre-net": {"ipv4_address": "10.89.3.200"}}
    assert nginx["depends_on"] == ["php"]  # start order kept
    hosts = {"nginx:10.89.3.200", "front:10.89.3.200", "php:10.89.3.201", "web:10.89.3.200"}
    assert set(nginx["extra_hosts"]) == set(php["extra_hosts"]) == hosts
    for svc in (nginx, php):
        assert not {"ports", "container_name", "restart", "links"} & set(svc)
        assert svc["platform"] == "linux/amd64"
    assert nginx["labels"]["pyre.role"] == "target"
    assert php["labels"]["pyre.role"] == "dependency" and php["labels"]["pyre.service"] == "php"
    assert php["environment"]["JAVA_OPTS"] == ""  # safety rules apply to every service


def test_patched_swaps_the_service_that_runs_the_vulnerable_image() -> None:
    r = _rw(
        NGINX_PHP,
        variant="patched",
        service="nginx",
        vulnerable_image="vulhub/php:7.2.10-fpm",
        variant_image="php:7.3.11-fpm",
        subnet="10.89.3.0/24",
    )
    assert r.compose["services"]["php"]["image"] == "php:7.3.11-fpm"
    assert r.compose["services"]["nginx"]["image"] == "nginx:1"
    assert any("runs in 'php', behind 'nginx'" in n for n in r.notes)


def test_dangerous_setting_in_a_helper_service_is_rejected() -> None:
    compose = {"services": {"web": {"image": "a"}, "db": {"image": "b", "privileged": True}}}
    with pytest.raises(LabComposeError, match="'db'"):
        _rw(compose, service="web", subnet="10.89.3.0/24")


def test_missing_files_finds_unfetched_bind_sources() -> None:
    compose = {
        "services": {
            "a": {"volumes": ["./conf/x.conf:/x", "./www:/var/www", "data:/data"]},
            "b": {"env_file": "./.env", "volumes": [{"type": "volume", "source": "./v"}]},
        }
    }
    assert compose_mod.missing_files(compose, {"conf/x.conf": "", "www/index.php": ""}) == [".env"]
    assert compose_mod.missing_files(compose, {}) == [".env", "conf/x.conf", "www"]


def test_plan_41773_ready_with_three_variants() -> None:
    tp = target_builder.plan("CVE-2021-41773", net.RecordedFetcher(REC))
    assert tp.status == "ready", tp.problems
    assert tp.variants == {
        "vulnerable": "vulhub/httpd:2.4.49",
        "patched": "httpd:2.4.51",
        "mitigated": "vulhub/httpd:2.4.49",
    }
    assert tp.verifiable  # verifier defined
    r = target_builder.render_compose(tp, "patched", network="n", run_id="r")
    assert r.files["Dockerfile"].splitlines()[0] == "FROM httpd:2.4.51"


def test_plan_library_cve_unresolved_and_render_refuses() -> None:
    tp = target_builder.plan("CVE-2021-44228", net.RecordedFetcher(REC))
    assert tp.status == "unresolved"
    with pytest.raises(NotReadyError):
        target_builder.render_compose(tp, "vulnerable", network="n", run_id="r")


def test_the_environment_directory_itself_is_never_missing() -> None:
    compose = {"services": {"web": {"volumes": [".:/app", "./x:/x"]}}}
    assert compose_mod.missing_files(compose, {}) == ["x"]
