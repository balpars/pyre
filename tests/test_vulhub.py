"""Vulhub index — environment files only; READMEs and scripts are never downloaded."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyre import net
from pyre.catalog import vulhub

REC = Path(__file__).parent / "recordings" / "http"


@pytest.fixture
def fetcher() -> net.RecordedFetcher:
    return net.RecordedFetcher(REC)


def test_index_maps_cves_to_env_dirs(fetcher: net.RecordedFetcher) -> None:
    idx = vulhub.load_index(fetcher)
    assert idx.paths_for("cve-2021-41773") == ["httpd/CVE-2021-41773"]
    assert idx.paths_for("CVE-2014-3120") == ["elasticsearch/CVE-2014-3120"]
    assert idx.paths_for("CVE-1999-0001") == []
    assert "conf/docker-php.conf" in idx.files["httpd/apache_parsing_vulnerability"]


def test_env_fetch_downloads_only_environment_files(fetcher: net.RecordedFetcher) -> None:
    idx = vulhub.load_index(fetcher)
    env = vulhub.fetch_env(fetcher, idx, "httpd/CVE-2021-41773")
    assert set(env.files) == {"Dockerfile", "docker-compose.yml"}
    assert "README.md" in env.skipped
    assert not any("README" in u or u.endswith(".png") for u in fetcher.requested)
    assert env.base_images == ["vulhub/httpd:2.4.49"]
    assert env.services[0].build and env.services[0].ports == ["8080:80"]
    assert env.source_ref.startswith("vulhub@") and env.source_ref.endswith("CVE-2021-41773")


def test_image_service_parsed(fetcher: net.RecordedFetcher) -> None:
    idx = vulhub.load_index(fetcher)
    env = vulhub.fetch_env(fetcher, idx, "log4j/CVE-2021-44228")
    assert env.services[0].image == "vulhub/solr:8.11.0"
    assert "5005:5005" in env.services[0].ports


@pytest.mark.parametrize(
    ("path", "allowed"),
    [
        ("docker-compose.yml", True),
        ("Dockerfile", True),
        ("conf/httpd.conf", True),
        ("README.md", False),
        ("poc.py", False),
        ("exploit/config.yml", False),
        ("start.sh", False),
        ("www/index.php", False),
        ("payload.xml", False),
    ],
)
def test_allowlist(path: str, allowed: bool) -> None:
    assert vulhub.is_allowed_file(path) is allowed


def test_missing_copied_files_reported() -> None:
    assert vulhub._copied_files("COPY start.sh /start.sh\nADD conf/ /etc/x/") == [
        "start.sh",
        "conf",
    ]


def test_image_version() -> None:
    assert vulhub.image_version("vulhub/httpd:2.4.49") == ("vulhub/httpd", "2.4.49")
    assert vulhub.image_version("localhost:5000/x") == ("localhost:5000/x", None)


class _RawFetcher:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = files
        self.fetched: list[str] = []

    def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
        name = url.split("/app/CVE-1/", 1)[1]
        self.fetched.append(name)
        return self.files[name]


def test_files_the_environment_references_are_fetched() -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    build: .\n"
        "    volumes: ['./www:/var/www/html', './entrypoint.sh:/e.sh', 'data:/data']\n"
        "  db:\n"
        "    image: mysql:5.7\n"
        "    volumes: ['./init/shell.sql:/docker-entrypoint-initdb.d/x.sql']\n"
    )
    dockerfile = (
        "FROM php:7.4-apache\n"
        "COPY --from=composer:2 /usr/bin/composer /usr/bin/composer\n"
        'COPY ["app.jar", "/app.jar"]\n'
        "COPY lib/*.php /var/www/lib/\n"
    )
    files = {
        "docker-compose.yml": compose,
        "Dockerfile": dockerfile,
        "www/index.php": "<?php echo 1;",
        "www/sub/a.php": "<?php echo 2;",
        "entrypoint.sh": "#!/bin/sh\nexec apache2-foreground\n",
        "init/shell.sql": "select 1;",
        "app.jar": "PK\x03\x04\x00\x00",
        "lib/x.php": "<?php",
        "poc.py": "print('never')",
        "notes.md": "x",
    }
    idx = vulhub.VulhubIndex(commit="c" * 40, envs={}, files={"app/CVE-1": list(files)})
    f = _RawFetcher(files)
    env = vulhub.fetch_env(f, idx, "app/CVE-1")  # type: ignore[arg-type]
    assert {"www/index.php", "www/sub/a.php", "entrypoint.sh", "lib/x.php"} <= set(env.files)
    assert "poc.py" not in f.fetched and "notes.md" not in f.fetched  # nothing unreferenced
    assert "init/shell.sql" not in f.fetched  # a denied name stays out even when mounted
    assert "app.jar" in env.skipped  # binary: fetched, then left out
    assert env.missing_build_files == ["app.jar", "init/shell.sql"]
    assert "usr/bin/composer" not in " ".join(env.missing_build_files)  # --from is no context file


def test_environment_mounted_whole_fetches_every_file_it_needs() -> None:
    compose = "services:\n  web:\n    image: vulhub/django:4.0.5\n    volumes: ['.:/app']\n"
    files = {
        "docker-compose.yml": compose,
        "app.py": "x = 1",
        "docker-entrypoint.sh": "#!/bin/bash\npython app.py\n",
        "vuln/views.py": "def v(): pass",
        "1.png": "\x89PNG\x00",
        "README.md": "# docs",
        "lib.so": "\x7fELF\x00",
    }
    idx = vulhub.VulhubIndex(commit="c" * 40, envs={}, files={"app/CVE-1": list(files)})
    f = _RawFetcher(files)
    env = vulhub.fetch_env(f, idx, "app/CVE-1")  # type: ignore[arg-type]
    assert {"app.py", "docker-entrypoint.sh", "vuln/views.py"} <= set(env.files)
    assert "README.md" not in f.fetched and "1.png" not in f.fetched
    # A screenshot is not needed; another binary the service may load is.
    assert env.missing_build_files == ["lib.so"]
    assert vulhub.referenced_paths(env.compose, env.files) == ["."]
    assert vulhub._norm("./conf/.") == "conf" and vulhub._norm("./") == "."
