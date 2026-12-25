"""Manifest readers and the gosec cgo report, against hostile project files (ADR-019)."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from scanners import gosec_scanner, pyre_scanner
from scanners.compliance import pip_audit_scanner
from scanners.cyclonedx_scanner import CycloneDXScanner
from scanners.license_scanner import LicenseScanner
from scanners.problems import start_collecting
from tests.hostile_repo import HostileRepo
from utils import scanner_proc


@pytest.fixture()
def repo(tmp_path: Path) -> HostileRepo:
    return HostileRepo(tmp_path)


@pytest.mark.parametrize(
    "source",
    [
        'import "C"\n', 'import "C" // the bridge\n', 'import ("C")\n', 'import (\n    "fmt"\n    "C"\n)\n',
        'import (\n\t// (cgo)\n\t"C" /* here */\n)\n', 'import /* x */ "C"\n', '  import\t"C";\n',
    ],
)  # fmt: skip
def test_every_spelling_of_the_cgo_import_is_reported(repo: HostileRepo, source: str) -> None:
    repo.write("c.go", f"package main\n\n// #cgo CFLAGS: -O2\n{source}")
    assert gosec_scanner._cgo_files(str(repo.root)) == ["c.go"]


@pytest.mark.parametrize(
    "source",
    [
        'import "fmt"\n\nvar s = "C"\n',
        'import (\n\t"fmt"\n)\n\nvar s = []string{\n\t"C",\n}\n',
        '// import "C"\n',
    ],
)
def test_the_letter_alone_is_not_a_cgo_import(repo: HostileRepo, source: str) -> None:
    repo.write("plain.go", f"package main\n\n{source}")
    assert gosec_scanner._cgo_files(str(repo.root)) == []


# -- Tools that read the project's own manifests, real ----------------------


@pytest.mark.skipif(not shutil.which("pyre"), reason="pyre is not installed")
def test_pyre_does_not_start_the_program_the_repository_names(repo: HostileRepo, tmp_path: Path) -> None:
    program = tmp_path / "program"
    program.write_text(f"#!/bin/sh\ntouch {repo.marker}\nexit 1\n")
    program.chmod(0o755)
    for name in (".pyre_configuration", "pkg/.pyre_configuration"):
        repo.write(name, json.dumps({"binary": str(program), "source_directories": ["."]}))
    repo.write("pkg/app.py", "x = 1\n")
    start_collecting()  # Pyre may not get far without its own binary; only the marker matters
    asyncio.run(pyre_scanner.scan(str(repo.root)))
    assert not repo.marker.exists()


@pytest.mark.skipif(not shutil.which("cyclonedx-py"), reason="cyclonedx-py is not installed")
def test_cyclonedx_reads_no_file_the_requirements_point_at(repo: HostileRepo, tmp_path: Path) -> None:
    (tmp_path / "outside.txt").write_text("outsidepkg==9.9.9\n")
    repo.write(
        "requirements.txt",
        "flask==2.0.0 \\\n    --hash=sha256:00\n-r ../outside.txt\n"
        f"--requirement={tmp_path / 'outside.txt'}\n  -c ../outside.txt\nrequests>=2\n",
    )
    findings = asyncio.run(CycloneDXScanner().scan(str(repo.root)))
    assert {part["name"] for part in findings[0]["components"]} == {"flask", "requests"}


@pytest.mark.skipif(not shutil.which("cyclonedx-py"), reason="cyclonedx-py is not installed")
@pytest.mark.parametrize("option", ["-r {0}", "--requirement={0}", "-c {0}"])
@pytest.mark.parametrize("mark", ["\ufeff", "\ufeff\ufeff", " \ufeff"])
def test_a_byte_order_mark_does_not_hide_an_option_line(
    repo: HostileRepo, tmp_path: Path, option: str, mark: str
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("outsidepkg==9.9.9\n")
    repo.write("requirements.txt", f"{mark}{option.format(outside)}\nflask==2.0.0\n")
    findings = asyncio.run(CycloneDXScanner().scan(str(repo.root)))
    assert {part["name"] for part in findings[0]["components"]} == {"flask"}


@pytest.mark.skipif(not shutil.which("cyclonedx-py"), reason="cyclonedx-py is not installed")
def test_cyclonedx_keeps_plain_requirements_and_says_what_it_left_out(repo: HostileRepo) -> None:
    repo.write(
        "requirements.txt",
        "\ufeffflask==2.0.0\nrequests[security, socks] >= 2, < 3 ; python_version > '3'  # web\n"
        "six\n--index-url http://127.0.0.1:9/simple\n# comment\n\n"
        "pkg @ file:///etc/hosts\n./local\ngit+http://127.0.0.1:9/x.git#egg=y\n-r more.txt\n",
    )
    problems = start_collecting()
    findings = asyncio.run(CycloneDXScanner().scan(str(repo.root)))
    assert {part["name"] for part in findings[0]["components"]} == {"flask", "requests", "six"}
    assert problems == [
        "cyclonedx-py left out 4 requirement lines that are not a package name with a version"
    ]


def test_pip_audit_reads_the_first_line_behind_a_byte_order_mark(repo: HostileRepo) -> None:
    repo.write("requirements.txt", "\ufeffflask==2.0.0\n")
    path = repo.root / "requirements.txt"
    assert pip_audit_scanner.split_pinned(pip_audit_scanner._requirements_of(path)) == (["flask==2.0.0"], 0)


@pytest.mark.skipif(not shutil.which("license-checker"), reason="license-checker is not installed")
def test_license_checker_reports_and_runs_nothing(repo: HostileRepo) -> None:
    repo.write(
        "package.json", json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"a": "1.0.0"}})
    )
    repo.write(
        "node_modules/a/package.json", json.dumps({"name": "a", "version": "1.0.0", "license": "GPL-3.0"})
    )
    repo.write("node_modules/a/index.js", f"require('fs').writeFileSync({json.dumps(str(repo.marker))}, 'x')")
    repo.write(".npmrc", "registry=http://127.0.0.1:9/\n")
    findings = asyncio.run(LicenseScanner().scan(str(repo.root)))
    assert [finding["package"] for finding in findings] == ["a"]
    assert not repo.marker.exists()


@pytest.mark.parametrize("tool", ["license-checker", "cyclonedx-py"])
def test_manifest_readers_are_not_started_in_the_checkout(repo: HostileRepo, tool: str) -> None:
    repo.write("package.json", "{}")
    repo.write("requirements.txt", "flask==2.0.0\n")
    captured: list[dict] = []

    async def start(*cmd: str, **options: object) -> None:
        captured.append(options)
        raise OSError("captured")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scanner_proc, "create_subprocess_exec", start)
        scanner = LicenseScanner() if tool == "license-checker" else CycloneDXScanner()
        setattr(scanner, "license_checker" if tool == "license-checker" else "binary", tool)
        start_collecting()
        asyncio.run(scanner.scan(str(repo.root)))
    assert captured and not captured[0].get("cwd")


@pytest.mark.skipif(not shutil.which("osv-scanner"), reason="osv-scanner is not installed")
def test_osv_scanner_accepts_the_switch_that_stops_it_building_go(repo: HostileRepo, tmp_path: Path) -> None:
    repo.write("app.txt", "nothing to resolve\n")
    result = scanner_proc.run(
        ["osv-scanner", "--format", "json", "--recursive", "--no-call-analysis=go", "--offline",
         str(repo.root)],
        capture_output=True, text=True, timeout=120, needs_network=False, checkout=str(repo.root),
    )  # fmt: skip
    assert result.returncode == 128, result.stderr  # "no package files", not a usage error
