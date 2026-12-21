"""Dependency-confusion scanner: lint fixtures per ecosystem, network lookup mocked (task 1.3)."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from scanners.depconf_lint import lint_jvm_repositories, lint_npm, lint_nuget, lint_pip, npm_scope_mappings
from scanners.dependency_confusion_scanner import (
    DependencyConfusionScanner,
    find_unclaimed,
    private_poetry_packages,
)


def _ids(findings):
    return [f["rule_id"] for f in findings]


# ---- pip ---------------------------------------------------------------

def test_should_flag_extra_index_url_in_requirements_and_pip_conf():
    assert _ids(lint_pip("requirements.txt", "--extra-index-url https://pypi.corp/simple\nacme-utils==1.0\n")) \
        == ["FKX-DC-001"]
    assert _ids(lint_pip("pip.conf", "[global]\nextra-index-url = https://pypi.corp/simple\n")) == ["FKX-DC-001"]


def test_should_not_flag_single_index_url():
    assert lint_pip("requirements.txt", "--index-url https://pypi.corp/simple\nrequests==2.32\n") == []


# ---- npm ---------------------------------------------------------------

def _lock(**resolved: str) -> str:
    return json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        **{f"node_modules/{n}": {"version": "1.0.0", "resolved": url} for n, url in resolved.items()},
    }})


LOCK = _lock(**{
    "@acme/auth": "https://npm.corp.example/@acme/auth/-/auth-1.0.0.tgz",
    "@types/node": "https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz",
    "left-pad": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
})


def test_should_flag_private_scoped_package_without_scope_mapping():
    findings = lint_npm("package-lock.json", LOCK, set())
    assert _ids(findings) == ["FKX-DC-002"]
    assert "@acme/auth" in findings[0]["title"]
    assert "@acme:registry=https://npm.corp.example/" in findings[0]["description"]


def test_should_not_flag_public_or_mapped_packages():
    mappings = npm_scope_mappings(["registry=https://registry.npmjs.org/\n@acme:registry=https://npm.corp.example/\n"])
    assert mappings == {"@acme"}
    assert lint_npm("package-lock.json", LOCK, mappings) == []


# ---- NuGet -------------------------------------------------------------

NUGET_BAD = """<configuration><packageSources>
  <add key="corp" value="https://nuget.corp/v3/index.json" />
  <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
</packageSources></configuration>"""
NUGET_GOOD = """<configuration><packageSources>
  <clear />
  <add key="corp" value="https://nuget.corp/v3/index.json" />
  <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
</packageSources>
<packageSourceMapping><packageSource key="corp"><package pattern="Acme.*" /></packageSource></packageSourceMapping>
</configuration>"""


def test_should_flag_nuget_without_clear_and_mapping():
    assert sorted(_ids(lint_nuget("NuGet.config", NUGET_BAD))) == ["FKX-DC-003", "FKX-DC-004"]


def test_should_not_flag_nuget_with_clear_and_mapping_or_single_source():
    assert lint_nuget("NuGet.config", NUGET_GOOD) == []
    single = '<packageSources><add key="corp" value="https://nuget.corp/v3/index.json"/></packageSources>'
    assert lint_nuget("NuGet.config", single) == []


# ---- Maven / Gradle ----------------------------------------------------

GRADLE_BAD = """repositories {
    mavenCentral()
    maven {
        url 'https://artifacts.corp.example/maven'
    }
}"""
GRADLE_BAD_NESTED = """repositories {
    maven { url = uri("https://repo1.maven.org/maven2") }
    maven {
        url = uri("https://artifacts.corp.example/maven")
    }
}"""
GRADLE_GOOD = """repositories {
    maven {
        url 'https://artifacts.corp.example/maven'
    }
    mavenCentral()
}"""
GRADLE_FILTERED = GRADLE_BAD.replace("url 'https", "content { includeGroup 'com.acme' }\n        url 'https")
POM_BAD = """<project><repositories>
  <repository><id>jitpack</id><url>https://jitpack.io</url></repository>
  <repository><id>corp</id><url>https://artifacts.corp.example/maven</url></repository>
</repositories></project>"""


@pytest.mark.parametrize("text", [GRADLE_BAD, GRADLE_BAD_NESTED, POM_BAD], ids=["gradle", "gradle-nested", "pom"])
def test_should_flag_public_repository_declared_before_private(text):
    assert _ids(lint_jvm_repositories("build.gradle", text)) == ["FKX-DC-005"]


@pytest.mark.parametrize("text", [GRADLE_GOOD, GRADLE_FILTERED, "repositories {\n    mavenCentral()\n}"],
                         ids=["private-first", "content-filter", "public-only"])
def test_should_not_flag_safe_repository_order(text):
    assert lint_jvm_repositories("build.gradle", text) == []


# ---- poetry internal names ---------------------------------------------

def test_should_take_internal_python_names_from_poetry_sources():
    lock = """[[package]]
name = "acme-billing"
version = "1.0"
[package.source]
type = "legacy"
url = "https://pypi.corp.example/simple"

[[package]]
name = "requests"
version = "2.32"
"""
    assert private_poetry_packages(lock) == ["acme-billing"]


# ---- registry lookup (opt-in, mocked) ----------------------------------

def _client(seen: list[str], missing: set[str]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(404 if any(m in str(request.url) for m in missing) else 200)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_should_never_contact_a_registry_by_default():
    seen: list[str] = []

    async def run():
        async with _client(seen, set()) as client:
            return await find_unclaimed({"npm": {"@acme/auth"}}, registry_lookup=False, http_client=client)

    assert asyncio.run(run()) == []
    assert seen == []


def test_should_report_unclaimed_names_when_opted_in():
    seen: list[str] = []

    async def run():
        async with _client(seen, {"acme-billing"}) as client:
            return await find_unclaimed({"npm": {"@acme/auth"}, "pypi": {"acme-billing"}},
                                        registry_lookup=True, http_client=client)

    findings = asyncio.run(run())
    assert seen == ["https://registry.npmjs.org/@acme%2Fauth", "https://pypi.org/pypi/acme-billing/json"]
    assert [(f["rule_id"], f["file_path"]) for f in findings] == [("FKX-DC-006", "pypi:acme-billing")]


def test_should_use_only_the_configured_mirror_without_public_opt_in():
    seen: list[str] = []

    async def run():
        async with _client(seen, {"auth"}) as client:
            return await find_unclaimed({"npm": {"@acme/auth"}, "pypi": {"acme-billing"}},
                                        registry_lookup=False, mirrors={"npm": "https://mirror.corp/npm/"},
                                        http_client=client)

    findings = asyncio.run(run())
    assert seen == ["https://mirror.corp/npm/@acme%2Fauth"]  # pypi: no mirror, no opt-in → untouched
    assert _ids(findings) == ["FKX-DC-006"]


def test_should_lint_whole_repo_and_skip_vendored_dirs(tmp_path):
    (tmp_path / "requirements.txt").write_text("--extra-index-url https://pypi.corp/simple\n")
    (tmp_path / "package-lock.json").write_text(LOCK)
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "requirements.txt").write_text("--extra-index-url https://evil/\n")
    findings = asyncio.run(DependencyConfusionScanner().scan(str(tmp_path)))
    assert sorted((f["file_path"], f["rule_id"]) for f in findings) == [
        ("package-lock.json", "FKX-DC-002"),
        ("requirements.txt", "FKX-DC-001"),
    ]
