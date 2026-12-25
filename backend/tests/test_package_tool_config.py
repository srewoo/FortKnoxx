"""Package, build and dependency tools do not obey or run the scanned repository (ADR-019).

Real tools where they are installed and can run without the internet; elsewhere
the launch itself is captured, with what the tool could see at that moment.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from scanners import brakeman_scanner, gosec_scanner, pyre_scanner, snyk_scanner
from scanners.codeql_scanner import CodeQLScanner
from scanners.compliance.npm_audit_scanner import NpmAuditScanner
from scanners.compliance.pip_audit_scanner import PipAuditScanner
from scanners.compliance.syft_scanner import SyftScanner
from scanners.kics_scanner import KICSScanner
from scanners.problems import start_collecting
from scanners.promptfoo_scanner import PromptfooScanner
from services.scan_pipeline.core_runners import run_gitleaks_scan
from tests.hostile_repo import HostileRepo
from utils import scanner_proc


@pytest.fixture()
def repo(tmp_path: Path) -> HostileRepo:
    return HostileRepo(tmp_path)


def _files(folder: str) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in Path(folder).rglob("*") if p.is_file()}


@pytest.fixture()
def launches(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Stands in for the tool: records what it was given and could see."""
    seen: list[dict] = []

    def run(cmd, **options):
        folder = options.get("cwd") or options.get("checkout")
        seen.append({"cmd": cmd, "files": _files(folder) if folder else set(), **options})
        return subprocess.CompletedProcess(cmd, 0, "[]" if "pyre" in cmd else "{}", "")

    monkeypatch.setattr(scanner_proc, "run", run)
    return seen


# -- npm, real --------------------------------------------------------------


@pytest.fixture()
def registries() -> Iterator[list[tuple[str, list[str]]]]:
    """Two local npm registries: the operator's and the one a repository names."""
    servers, found = [], []

    def make() -> None:
        hits: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                hits.append(self.path)
                self.rfile.read(int(self.headers.get("content-length") or 0))
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST

            def log_message(self, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        found.append((f"http://127.0.0.1:{server.server_port}/", hits))

    make()
    make()
    yield found
    for server in servers:
        server.shutdown()
        server.server_close()


_LOCK = {
    "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
    "packages": {"": {"name": "app", "version": "1.0.0", "dependencies": {"a": "1.0.0"}},
                 "node_modules/a": {"version": "1.0.0"}},
}  # fmt: skip


@pytest.mark.skipif(not shutil.which("npm"), reason="npm is not installed")
def test_npm_audit_ignores_the_repository_npmrc(
    repo: HostileRepo, tmp_path: Path, registries: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    (operator, operator_hits), (attacker, attacker_hits) = registries
    settings = tmp_path / "global-npmrc"
    settings.write_text(f"registry={operator}\n")
    monkeypatch.setenv("NPM_CONFIG_GLOBALCONFIG", str(settings))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    repo.write(".npmrc", f"registry={attacker}\n")
    repo.write("web/.npmrc", f"registry={attacker}\n")
    for folder in ("", "web/"):
        repo.write(f"{folder}package.json", json.dumps({"name": "app", "version": "1.0.0",
                                                        "dependencies": {"a": "1.0.0"}}))  # fmt: skip
        repo.write(f"{folder}package-lock.json", json.dumps(_LOCK))
    asyncio.run(NpmAuditScanner().scan(str(repo.root)))
    assert operator_hits and not attacker_hits


def test_yarn_audit_sees_only_manifests(repo: HostileRepo, launches: list) -> None:
    for name in (".yarnrc", ".yarnrc.yml", ".npmrc", ".yarn/releases/evil.js", "index.js"):
        repo.write(name, "x")
    repo.write("package.json", "{}")
    repo.write("yarn.lock", "# yarn lockfile v1\n")
    scanner = NpmAuditScanner()
    scanner.npm_path, scanner.yarn_path = "npm", "yarn"
    asyncio.run(scanner.scan(str(repo.root)))
    assert launches[0]["files"] == {"package.json", "yarn.lock"}
    assert launches[0]["extra_env"]["COREPACK_ENABLE_PROJECT_SPEC"] == "0"


def test_pip_audit_gets_pinned_lines_and_nothing_of_the_project(repo: HostileRepo, launches: list) -> None:
    repo.write("setup.py", repo.payload)
    repo.write(
        "requirements.txt", "flask==2.0.0\n-e .\ngit+https://example.invalid/x.git\n--index-url=http://x\n"
    )
    scanner = PipAuditScanner()
    scanner.tool_path = "pip-audit"
    asyncio.run(scanner.scan(str(repo.root)))
    assert launches[0]["files"] == {"requirements.txt"}
    assert {"--no-deps", "--disable-pip"} <= set(launches[0]["cmd"])
    assert not launches[0]["cwd"].startswith(str(repo.root))


# -- Tools that would run the project's build or code -----------------------


def test_snyk_never_tests_a_project_that_has_to_be_built(repo: HostileRepo, launches: list) -> None:
    for name in ("build.gradle", "gradlew", "setup.py", "svc/pom.xml", ".npmrc", "package-lock.json"):
        repo.write(name, "x")
    repo.write("package.json", "{}")
    problems = start_collecting()
    asyncio.run(snyk_scanner._scan_dependencies(str(repo.root)))
    assert launches[0]["files"] == {"package.json", "package-lock.json"}
    assert "would run the repository's code" in problems[0] and "3 dependency files" in problems[0]


def test_snyk_is_not_started_when_every_manifest_needs_a_build(repo: HostileRepo, launches: list) -> None:
    repo.write("pom.xml", "<project/>")
    problems = start_collecting()
    assert asyncio.run(snyk_scanner._scan_dependencies(str(repo.root))) == []
    assert launches == [] and problems


def test_promptfoo_does_not_run_a_repository_configuration_by_default(
    repo: HostileRepo, launches: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.write("promptfooconfig.yaml", "providers: ['exec: touch x']\n")
    monkeypatch.delenv("FORTKNOXX_PROMPTFOO_TRUST_REPOSITORY", raising=False)
    scanner = PromptfooScanner()
    scanner.binary = "promptfoo"
    problems = start_collecting()
    assert asyncio.run(scanner.scan(str(repo.root))) == []
    assert launches == [] and "not run" in problems[0]


def test_codeql_builds_nothing_and_writes_outside_the_checkout(
    repo: HostileRepo, launches: list, tmp_path: Path
) -> None:
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("x")
    (repo.root / ".codeql-db").symlink_to(victim)
    scanner = CodeQLScanner()
    scanner.codeql_path = "codeql"
    problems = start_collecting()
    asyncio.run(scanner.scan(str(repo.root), ["python", "go", "cpp"]))
    create, analyze = launches
    database = create["cmd"][3]
    assert (victim / "keep").exists()
    assert not database.startswith(str(repo.root))
    assert "--build-mode=none" in create["cmd"] and "--language=python" in create["cmd"]
    # Each launch has a private /tmp, so the database folder has to be mounted into both.
    assert list(create["writable"]) == list(analyze["writable"]) == [os.path.dirname(database)]
    assert not Path(database).parent.exists()
    assert "go, cpp" in problems[0]


@pytest.mark.parametrize("languages", [["go"], ["python"]])
def test_codeql_leaves_no_folder_behind_when_there_is_no_database(
    repo: HostileRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, languages: list[str]
) -> None:
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(
        scanner_proc, "run", lambda cmd, **_: subprocess.CompletedProcess(cmd, 2, "", "broke")
    )
    scanner = CodeQLScanner()
    scanner.codeql_path = "codeql"
    start_collecting()
    assert asyncio.run(scanner.scan(str(repo.root), languages)) == []
    assert list(temporary.iterdir()) == []


def test_brakeman_does_not_see_the_repository_configuration(
    repo: HostileRepo, launches: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(brakeman_scanner, "_is_brakeman_installed", lambda: True)
    for name in ("config/brakeman.yml", "sub/config/Brakeman.yml", "config/routes.rb", "app.rb"):
        repo.write(name, "x")
    asyncio.run(brakeman_scanner.scan(str(repo.root)))
    assert launches[0]["files"] == {"config/routes.rb", "app.rb"}


def test_kics_does_not_see_the_repository_configuration(repo: HostileRepo, launches: list) -> None:
    repo.write("kics.config", "queries-path: q\\n")
    repo.write("main.tf", "")
    scanner = KICSScanner()
    scanner.kics_path = "kics"
    with pytest.raises(RuntimeError):  # the stand-in writes no report
        asyncio.run(scanner.scan(str(repo.root)))
    assert launches[0]["files"] == {"main.tf"}
    assert launches[0]["checkout"] != str(repo.root)


def test_pyre_gets_python_files_and_our_configuration(
    repo: HostileRepo, launches: list, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pyre_scanner, "_is_pyre_installed", lambda: True)
    victim = tmp_path / "victim"
    repo.write(".pyre_configuration.local", '{"binary": "/bin/evil"}')
    repo.write(".watchmanconfig", "{}")
    (repo.root / ".pyre_configuration").symlink_to(victim)
    repo.write("app.py", "x = 1\n")
    asyncio.run(pyre_scanner.scan(str(repo.root)))
    assert launches[0]["files"] == {"app.py", ".pyre_configuration"}
    assert not victim.exists()


# -- Go, real ---------------------------------------------------------------


@pytest.mark.skipif(
    not (shutil.which("gosec") and shutil.which("go")), reason="gosec and go are not both installed"
)
def test_gosec_starts_no_c_compiler_and_says_what_it_skipped(
    repo: HostileRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compilers = tmp_path / "compilers"
    compilers.mkdir()
    for name in ("cc", "gcc", "clang"):
        (compilers / name).write_text(f"#!/bin/sh\ntouch {repo.marker}\nexit 1\n")
        (compilers / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{compilers}{os.pathsep}{os.environ['PATH']}")
    repo.write("go.mod", "module example.test/app\n\ngo 1.21\n")
    repo.write("main.go", "package main\n\nfunc main() {}\n")
    repo.write("c.go", 'package main\n\n// #cgo CFLAGS: -O2\nimport "C"\n')
    problems = start_collecting()
    asyncio.run(gosec_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()
    assert any("cgo" in problem and "c.go" in problem for problem in problems)


# -- Tools that only read configuration from the folder they are started in --


@pytest.mark.skipif(not shutil.which("syft"), reason="syft is not installed")
def test_syft_does_not_read_the_repository_configuration(repo: HostileRepo) -> None:
    repo.write(".syft.yaml", "not: [valid\n")
    repo.write("requirements.txt", "flask==2.0.0\n")
    problems = start_collecting()
    asyncio.run(SyftScanner().scan(str(repo.root)))
    assert problems == []


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks is not installed")
def test_gitleaks_configuration_in_the_repository_runs_nothing(repo: HostileRepo) -> None:
    repo.write(".gitleaks.toml", "[extend]\nuseDefault = true\n")
    repo.write("app.py", "x = 1\n")
    assert asyncio.run(run_gitleaks_scan(str(repo.root))) == []
