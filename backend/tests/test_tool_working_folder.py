"""No tool is started inside the scanned repository unless its wrapper asks for that.

Several tools read configuration from the folder they are started in. A stand-in
bubblewrap that only honours ``--chdir`` reproduces where the sandbox starts them.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from scanners import cargo_audit_scanner
from scanners.grype_scanner import GrypeScanner
from scanners.problems import start_collecting
from scanners.quality.hadolint_scanner import HadolintScanner
from scanners.quality.radon_scanner import RadonScanner
from services.scan_pipeline.core_runners import run_trivy_scan
from tests.hostile_repo import HostileRepo
from utils import scanner_proc, scanner_sandbox

_STAND_IN = """#!/bin/sh
while [ "$1" != "--" ]; do
  if [ "$1" = "--chdir" ]; then folder="$2"; shift; fi
  shift
done
shift
cd "$folder" || exit 97
exec "$@"
"""


def _needs(tool: str) -> pytest.MarkDecorator:
    return pytest.mark.skipif(not shutil.which(tool), reason=f"{tool} is not installed")


@pytest.fixture()
def repo(tmp_path: Path) -> HostileRepo:
    return HostileRepo(tmp_path)


def _program(path: Path, script: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(script)
    path.chmod(0o755)
    return path


@pytest.fixture()
def sandboxed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tools start where bubblewrap would start them; no real host is reachable."""
    folder = _program(tmp_path / "stand-in" / "bwrap", _STAND_IN).parent
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "auto")
    monkeypatch.setattr(scanner_sandbox, "_works", lambda bwrap: True)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")


@pytest.fixture()
def listener() -> Iterator[tuple[str, list[str]]]:
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            self.send_response(404)
            self.end_headers()

        do_POST = do_GET

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", hits
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("sandbox", ["off", "auto"])
def test_a_tool_with_no_folder_of_its_own_starts_in_its_private_home(
    repo: HostileRepo, sandboxed: None, monkeypatch: pytest.MonkeyPatch, sandbox: str
) -> None:
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", sandbox)
    result = scanner_proc.run(
        ["sh", "-c", 'pwd -P; cd "$HOME" && pwd -P'],
        capture_output=True, text=True, needs_network=False, checkout=str(repo.root),
    )  # fmt: skip
    started, home = result.stdout.split()
    assert started == home


@pytest.mark.usefixtures("stand_in_tools")
def test_a_program_named_by_a_relative_path_still_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _program(tmp_path / "tools" / "tool", "#!/bin/sh\necho ran\n")
    monkeypatch.chdir(tmp_path)
    result = scanner_proc.run(["tools/tool"], capture_output=True, text=True, needs_network=False)
    assert result.stdout == "ran\n"


@_needs("radon")
def test_radon_cannot_be_told_where_to_write(repo: HostileRepo, sandboxed: None) -> None:
    repo.write("radon.cfg", f"[radon]\noutput_file = {repo.marker}\n")
    repo.write("app.py", "def f(a):\n" + "    if a:\n        a += 1\n" * 15 + "    return a\n")
    found = asyncio.run(RadonScanner().scan(str(repo.root)))
    assert not repo.marker.exists()
    assert found


@_needs("grype")
def test_grype_does_not_obey_the_repository(
    repo: HostileRepo, sandboxed: None, listener: tuple[str, list[str]], tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    url, hits = listener
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(tmp_path / "grype-db"))
    repo.write(".grype.yaml", f"db:\n  update-url: {url}/db\n")
    repo.write("requirements.txt", "flask==2.0.0\n")
    with pytest.raises(RuntimeError):  # no database and no way out
        asyncio.run(GrypeScanner().scan(str(repo.root)))
    assert hits == []


@_needs("trivy")
def test_trivy_does_not_send_the_scan_where_the_repository_says(
    repo: HostileRepo, sandboxed: None, listener: tuple[str, list[str]], tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    url, hits = listener
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy-cache"))
    repo.write("trivy.yaml", f"server:\n  addr: {url}\n")
    repo.write("requirements.txt", "flask==2.0.0\n")
    with pytest.raises(RuntimeError):
        asyncio.run(run_trivy_scan(str(repo.root)))
    assert hits == []


@_needs("hadolint")
def test_hadolint_rules_cannot_be_switched_off(repo: HostileRepo, sandboxed: None) -> None:
    repo.write(".hadolint.yaml", "ignored: [DL3007]\n")
    repo.write("Dockerfile", "FROM alpine:latest\n")
    found = asyncio.run(HadolintScanner().scan(str(repo.root)))
    assert any("DL3007" in str(finding) for finding in found)


@_needs("cargo")
def test_cargo_aliases_in_the_repository_never_replace_cargo_audit(
    repo: HostileRepo, sandboxed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real cargo is on PATH; cargo-audit is a stand-in so that no advisory database is fetched."""
    report = json.dumps({"vulnerabilities": {"list": []}, "warnings": {}})
    folder = _program(tmp_path / "audit" / "cargo-audit", f"#!/bin/sh\necho '{report}'\n").parent
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FORTKNOXX_SCANNER_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo-home"))
    repo.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n')
    repo.write("Cargo.lock", 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n')
    repo.write(".cargo/config.toml", '[alias]\naudit = "run --offline --"\n')
    repo.write(
        "src/main.rs", f'fn main() {{ std::fs::write({json.dumps(str(repo.marker))}, "x").unwrap(); }}\n'
    )
    problems = start_collecting()
    assert asyncio.run(cargo_audit_scanner.scan(str(repo.root))) == []
    assert not repo.marker.exists()
    assert problems == []
