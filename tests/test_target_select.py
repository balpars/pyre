"""Target selection — versions from the CVE data; Vulhub is only a candidate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyre import context, net, target_select
from pyre.catalog import vulhub
from pyre.catalog.vulhub import VulhubEnv
from pyre.context import CveContext, RelatedCve, VersionRange

REC = Path(__file__).parent / "recordings" / "http"


@pytest.fixture
def fetcher() -> net.RecordedFetcher:
    return net.RecordedFetcher(REC)


def _choose(cve: str, f: net.RecordedFetcher) -> target_select.TargetChoice:
    ctx = context.gather(cve, f)
    idx = vulhub.load_index(f)
    envs = [vulhub.fetch_env(f, idx, p) for p in idx.paths_for(cve)]
    return target_select.choose(ctx, envs, target_select.DockerHubTags(f))


def test_41773_vulnerable_patched_mitigated(fetcher: net.RecordedFetcher) -> None:
    tc = _choose("CVE-2021-41773", fetcher)
    assert tc.status == "ok"
    assert tc.vulnerable and tc.vulnerable.image == "vulhub/httpd:2.4.49"
    assert tc.vulnerable.source == "vulhub"
    # The fix in 2.4.50 was incomplete (CVE-2021-42013) → patched must be 2.4.51.
    assert tc.patched and tc.patched.image == "httpd:2.4.51"
    assert "2.4.50" in tc.patched.reason
    assert tc.mitigated and tc.mitigated.version == "2.4.49"
    assert tc.vulhub_env and tc.vulhub_env.endswith("httpd/CVE-2021-41773")


def test_3120_patched_skips_missing_image_versions(fetcher: net.RecordedFetcher) -> None:
    tc = _choose("CVE-2014-3120", fetcher)
    assert tc.vulnerable and tc.vulnerable.image == "vulhub/elasticsearch:1.1.1"
    # No 1.2.x image; a full version is chosen, not the floating '1.3' tag.
    assert tc.patched and tc.patched.image == "elasticsearch:1.3.7"
    assert "1.2.0" in tc.patched.reason
    assert tc.mitigated is None  # no configuration-dependent condition


def test_library_product_is_unresolved_with_reason(fetcher: net.RecordedFetcher) -> None:
    tc = _choose("CVE-2021-44228", fetcher)
    assert tc.status == "unresolved" and tc.product == "apache:log4j"
    assert "library" in tc.reasons[0]


class _Tags:
    def __init__(self, data: dict[str, list[str]]) -> None:
        self.data = data

    def versions(self, repo: str, flavor: str = "") -> list[str]:
        return self.data.get(repo, [])


def _ctx(**kw: object) -> CveContext:
    base: dict[str, object] = {
        "cve_id": "CVE-2099-0001",
        "products": ["apache:http_server"],
        "affected": [VersionRange(product="apache:http_server", source="nvd", exact="2.4.49")],
    }
    base.update(kw)
    return CveContext.model_validate(base)


def _env(image: str) -> VulhubEnv:
    return VulhubEnv(
        path="httpd/CVE-2099-0001",
        commit="c" * 40,
        files={"Dockerfile": f"FROM {image}\n", "docker-compose.yml": "services: {}"},
        base_images=[image],
    )


def test_vulhub_env_outside_range_is_rejected() -> None:
    tags = _Tags({"library/httpd": ["2.4.48", "2.4.49", "2.4.51"]})
    tc = target_select.choose(_ctx(), [_env("vulhub/httpd:2.4.43")], tags)
    assert any("2.4.43" in r and "rejected" in r for r in tc.rejected)
    assert tc.vulnerable and tc.vulnerable.image == "httpd:2.4.49"
    assert tc.vulnerable.source == "registry"


def test_no_image_in_range_is_unresolved() -> None:
    tc = target_select.choose(_ctx(), [], _Tags({"library/httpd": ["2.4.51"]}))
    assert tc.status == "unresolved"
    assert "has an image" in tc.reasons[0]


def test_incomplete_fix_moves_patched_forward() -> None:
    related = [
        RelatedCve(
            cve_id="CVE-2099-0002",
            relation="incomplete_fix_of",
            summary="",
            affected=[VersionRange(product="apache:http_server", source="nvd", exact="2.4.50")],
        )
    ]
    tags = _Tags({"library/httpd": ["2.4.49", "2.4.50", "2.4.51"]})
    assert target_select.choose(_ctx(), [], tags).patched.image == "httpd:2.4.50"  # type: ignore[union-attr]
    tc = target_select.choose(_ctx(related=related), [], tags)
    assert tc.patched and tc.patched.image == "httpd:2.4.51"


def test_unknown_product_is_unresolved() -> None:
    tc = target_select.choose(_ctx(products=["acme:widget"]), [], _Tags({}))
    assert tc.status == "unresolved" and "product catalog" in tc.reasons[0]


def test_floating_tags_ignored_when_full_versions_exist() -> None:
    tags = _Tags({"library/httpd": ["2.4", "2.4.49", "2.4.51"]})
    tc = target_select.choose(_ctx(), [], tags)
    assert tc.patched and tc.patched.version == "2.4.51"


# ---------- recipe targets (React2Shell: Next.js built from catalog/recipes/nextjs-app) ----------


def _next_ctx() -> CveContext:
    ranges = [
        VersionRange(product="vercel:next.js", source="nvd", start="15.5.0", end="15.5.7"),
        VersionRange(product="vercel:next.js", source="nvd", start="16.0.0", end="16.0.7"),
    ]
    return CveContext.model_validate(
        {
            "cve_id": "CVE-2025-55182",
            "products": ["facebook:react", "vercel:next.js"],  # react: not in the catalog
            "affected": ranges,
        }
    )


def test_recipe_versions_come_from_the_registry_and_the_cve_ranges() -> None:
    tags = _Tags({"npm:next": ["15.5.6", "15.5.7", "16.0.5", "16.0.6", "16.0.7", "16.0.8"]})
    tc = target_select.choose(_next_ctx(), [], tags)
    assert tc.status == "ok" and tc.product == "vercel:next.js" and tc.product_kind == "recipe"
    assert tc.recipe == "nextjs-app"
    assert tc.vulnerable and tc.vulnerable.image == "pyre-recipe/nextjs-app:16.0.6"
    assert tc.vulnerable.source == "recipe" and "next releases on npm" in tc.vulnerable.reason
    assert tc.patched and tc.patched.image == "pyre-recipe/nextjs-app:16.0.7"
    assert tc.mitigated is None


# ---------- recipe from image tags (php2shell: PHP in Apache, catalog/recipes/php-apache) ----------


def _php_ctx() -> CveContext:
    ranges = [
        VersionRange(product="php:php", source="nvd", start="8.4.0", end="8.4.27"),
        VersionRange(product="php:php", source="nvd", start="8.5.0", end="8.5.12"),
    ]
    return CveContext.model_validate(
        {"cve_id": "CVE-2026-109618", "products": ["php:php"], "affected": ranges}
    )


def _php_recipe() -> dict[str, target_select.ProductInfo]:
    products = target_select.load_products()
    products["php:php"] = target_select.ProductInfo(
        kind="recipe",
        registry="docker",
        package="library/php",
        flavor="-apache",
        recipe="php-apache",
        mitigated=True,
    )
    return products


def test_recipe_versions_can_come_from_one_flavor_of_image_tags() -> None:
    # only the -apache tags count (the recipe builds FROM php:<version>-apache)
    tags = _Tags({"docker:library/php#-apache": ["8.4.26", "8.5.11", "8.5.13"]})
    tc = target_select.choose(_php_ctx(), [], tags, products=_php_recipe())
    assert tc.status == "ok" and tc.recipe == "php-apache"
    assert tc.vulnerable and tc.vulnerable.image == "pyre-recipe/php-apache:8.5.11"
    assert tc.patched and tc.patched.image == "pyre-recipe/php-apache:8.5.13"
    # the mitigated variant: the vulnerable version, in its own repository (tag = PYRE_VERSION)
    assert tc.mitigated and tc.mitigated.image == "pyre-recipe/php-apache-mitigated:8.5.11"


def test_registry_versions_read_a_docker_source_with_its_flavor() -> None:
    seen: list[tuple[str, str]] = []

    class Docker:
        def versions(self, repo: str, flavor: str = "") -> list[str]:
            seen.append((repo, flavor))
            return ["8.5.11"]

    tags = target_select.RegistryVersions.__new__(target_select.RegistryVersions)
    tags.docker = Docker()  # type: ignore[assignment]
    assert tags.versions("docker:library/php#-apache") == ["8.5.11"]
    assert seen == [("library/php", "-apache")]


def test_recipe_without_a_release_in_range_is_unresolved() -> None:
    tc = target_select.choose(_next_ctx(), [], _Tags({"npm:next": ["14.2.0", "16.1.0"]}))
    assert tc.status == "unresolved" and "npm:next" in tc.reasons[0]


def test_npm_versions_keep_stable_releases_only() -> None:
    class F:
        def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
            assert url.endswith("/next") and source == "npm"
            assert headers and "install-v1" in headers["Accept"]
            return '{"versions": {"16.0.7": {}, "16.0.6": {}, "16.1.0-canary.3": {}, "9.0.0": {}}}'

    assert target_select.NpmVersions(F()).versions("next") == ["9.0.0", "16.0.6", "16.0.7"]


class _HubFetcher:
    """Hub pages until `cap`, then 403; the registry API answers with every tag."""

    def __init__(self, pages: list[list[str]], cap: int, registry: list[str]) -> None:
        self.pages, self.cap, self.registry = pages, cap, registry
        self.urls: list[str] = []
        self.auth: list[str] = []

    def get_text(self, url: str, *, source: str, headers: dict[str, str] | None = None) -> str:
        self.urls.append(url)
        if url.startswith("https://auth.docker.io/"):
            return json.dumps({"token": "t0k"})
        if url.startswith("https://registry-1.docker.io/"):
            self.auth.append((headers or {}).get("Authorization", ""))
            return json.dumps({"tags": self.registry})
        page = len([u for u in self.urls if "hub.docker.com" in u])
        if page > self.cap:
            raise net.FetchError("dockerhub: HTTP 403")
        nxt = f"https://hub.docker.com/next?page={page + 1}" if page < len(self.pages) else None
        return json.dumps({"results": [{"name": n} for n in self.pages[page - 1]], "next": nxt})


def test_split_tag() -> None:
    assert target_select.split_tag("7.2.10-fpm") == ("7.2.10", "-fpm")
    assert target_select.split_tag("2.4.49") == ("2.4.49", "")
    assert target_select.split_tag("7.2.29-fpm-alpine3.11") == ("7.2.29", "-fpm-alpine3.11")
    assert target_select.split_tag("latest") is None and target_select.split_tag("8.1-x") == (
        "8.1",
        "-x",
    )


def test_versions_by_flavor_and_registry_when_the_hub_listing_is_cut_short() -> None:
    full = ["7.2.24-fpm", "7.2.24", "7.2.9-fpm", "7.2.24-fpm-alpine", "latest"]
    f = _HubFetcher([["8.0.1"], ["8.0.0"], ["7.9.9"]], cap=2, registry=full)
    tags = target_select.DockerHubTags(f)  # type: ignore[arg-type]
    assert tags.versions("library/php", "-fpm") == ["7.2.9", "7.2.24"]
    assert tags.versions("library/php") == ["7.2.24"]
    assert f.auth == ["Bearer t0k"]  # one registry call, then cached
    short = _HubFetcher([["2.4.51", "2.4.51-alpine"], ["2.4.49"]], cap=9, registry=[])
    assert target_select.DockerHubTags(short).versions("library/httpd") == ["2.4.49", "2.4.51"]  # type: ignore[arg-type]
    assert not any("registry" in u for u in short.urls)  # a complete Hub listing is enough


class _FlavorTags:
    def __init__(self, data: dict[tuple[str, str], list[str]]) -> None:
        self.data = data

    def versions(self, repo: str, flavor: str = "") -> list[str]:
        return self.data.get((repo, flavor), [])


def test_patched_keeps_the_vulnerable_images_flavor() -> None:
    ctx = _ctx(affected=[VersionRange(product="apache:http_server", source="nvd", end="2.4.51")])
    tags = _FlavorTags(
        {("library/httpd", ""): ["2.4.52"], ("library/httpd", "-alpine"): ["2.4.51"]}
    )
    tc = target_select.choose(ctx, [_env("vulhub/httpd:2.4.49-alpine")], tags)
    assert tc.vulnerable and (tc.vulnerable.version, tc.vulnerable.flavor) == ("2.4.49", "-alpine")
    assert tc.patched and tc.patched.image == "httpd:2.4.51-alpine"
    assert "-alpine" in tc.patched.reason


def _gitlab_ctx() -> CveContext:
    return CveContext.model_validate(
        {
            "cve_id": "CVE-2099-0002",
            "products": ["gitlab:gitlab"],
            "affected": [
                VersionRange(product="gitlab:gitlab", source="nvd", start="19.3.0", end="19.3.2")
            ],
        }
    )


def test_patched_uses_the_tag_suffix_of_the_official_repository() -> None:
    tags = _FlavorTags(
        {
            ("vulhub/gitlab", ""): ["19.3.1", "19.4.1"],
            ("gitlab/gitlab-ce", "-ce.0"): ["19.3.0", "19.3.1", "19.3.2", "19.3.3"],
        }
    )
    env = VulhubEnv(
        path="gitlab/CVE-2099-0002",
        commit="c" * 40,
        files={"docker-compose.yml": "services: {}"},
        services=[vulhub.ComposeService(name="web", image="vulhub/gitlab:19.3.1")],
    )
    tc = target_select.choose(_gitlab_ctx(), [env], tags)
    assert tc.vulnerable and tc.vulnerable.image == "vulhub/gitlab:19.3.1"
    assert tc.patched and tc.patched.image == "gitlab/gitlab-ce:19.3.2-ce.0"
    assert tc.patched.flavor == "-ce.0" and "-ce.0" in tc.patched.reason


def test_vulnerable_from_the_official_repository_keeps_its_tag_suffix() -> None:
    tags = _FlavorTags({("gitlab/gitlab-ce", "-ce.0"): ["19.3.0", "19.3.1", "19.3.2"]})
    tc = target_select.choose(_gitlab_ctx(), [], tags)
    assert tc.vulnerable and tc.vulnerable.image == "gitlab/gitlab-ce:19.3.1-ce.0"
    assert tc.patched and tc.patched.image == "gitlab/gitlab-ce:19.3.2-ce.0"


def test_a_pinned_vulnerable_version_and_the_patched_release_of_its_line() -> None:
    # Public php2shell PoCs are tuned to one build (8.4.26); the patched control is 8.4.27.
    tags = _Tags({"docker:library/php#-apache": ["8.4.26", "8.4.27", "8.5.11", "8.5.13"]})
    tc = target_select.choose(_php_ctx(), [], tags, products=_php_recipe(), pin="8.4.26")
    assert tc.vulnerable and tc.vulnerable.image == "pyre-recipe/php-apache:8.4.26"
    assert "pinned" in tc.vulnerable.reason
    assert tc.patched and tc.patched.image == "pyre-recipe/php-apache:8.4.27"
    assert tc.mitigated and tc.mitigated.image == "pyre-recipe/php-apache-mitigated:8.4.26"
    # a pin outside the affected ranges (or without a release) leaves the plan unresolved
    off = target_select.choose(_php_ctx(), [], tags, products=_php_recipe(), pin="8.4.27")
    assert off.status == "unresolved" and "8.4.27" in off.reasons[0]
