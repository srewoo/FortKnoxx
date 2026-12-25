"""Partly failed tools: what they did find is kept, and what they missed is said."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from engines.sast_config import parse_semgrep_output
from scanners import gosec_scanner
from scanners.compliance.pip_audit_scanner import PipAuditScanner, split_pinned
from scanners.problems import start_collecting
from scanners.snyk_deps import parse_output
from services.scan_pipeline.persist import _licenses_checked
from utils import scanner_proc


@pytest.mark.asyncio
async def test_gosec_names_the_files_it_could_not_compile(tmp_path, monkeypatch):
    (tmp_path / "a.go").write_text("package a\n")
    issue = {"severity": "HIGH", "line": "3", "file": str(tmp_path / "a.go"), "rule_id": "G204"}
    errors = {"-": [{"error": "old toolchain"}], str(tmp_path / "b.go"): [{"error": "undefined: x"}]}
    report = json.dumps({"Golang errors": errors, "Issues": [issue]})
    commands = []

    def run(cmd, **_):
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, report, "")

    monkeypatch.setattr(gosec_scanner, "_is_gosec_installed", lambda: True)
    monkeypatch.setattr(gosec_scanner, "_has_go_files", lambda _: True)
    monkeypatch.setattr(scanner_proc, "run", run)
    problems = start_collecting()
    assert len(await gosec_scanner.scan(str(tmp_path))) == 1
    assert problems == ["gosec could not compile 1 files, e.g. b.go"]
    assert "-quiet" not in commands[-1]  # it hides exactly this


def test_semgrep_mentions_files_it_gave_up_on_but_not_partly_parsed_ones():
    errors = [
        {"type": "PartialParsing", "level": "warn", "path": "a.js", "message": "m"},
        {"type": "Timeout", "level": "warn", "path": "b.js", "message": "m"},
    ]
    problems = start_collecting()
    parse_semgrep_output(0, json.dumps({"results": [], "errors": errors}), "")
    assert problems == ["Semgrep gave up on 1 files, e.g. b.js"]


def test_snyk_mentions_the_project_it_could_not_check():
    good = {"vulnerabilities": [{"id": "S1", "packageName": "a", "version": "1"}], "targetFile": "go.mod"}
    problems = start_collecting()
    assert len(parse_output([good, {"error": "no lock file", "path": "web"}])) == 1
    assert problems == ["Snyk could not check web: no lock file"]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("Django==3.2.0", (["Django==3.2.0"], 0)),
        ("uvicorn[standard]==0.1 ; python_version > '3'", (["uvicorn==0.1"], 0)),
        ("jinja2==2.10 \\", (["jinja2==2.10"], 0)),
        ("requests>=2", ([], 1)),
        ("flask", ([], 1)),
        ("evil @ git+https://x.io/evil", ([], 1)),
        ("-e .", ([], 0)),
        ("--index-url https://x.io", ([], 0)),
        ("# django==1", ([], 0)),
        ("django==3.*", ([], 1)),
    ],
)
def test_only_exact_versions_are_audited(line, expected):
    assert split_pinned([line]) == expected


@pytest.mark.asyncio
async def test_pip_audit_never_installs_and_never_reads_the_repository_file(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text(
        "--index-url https://evil.io\n-e .\nDjango==3.2.0\ndjango==4.0\n"
    )
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["flask==1.0", "x>1"]\n')
    seen = []

    def run(cmd, **_):
        seen.append((cmd, Path(cmd[cmd.index("--requirement") + 1]).read_text()))
        return subprocess.CompletedProcess(cmd, 0, '{"dependencies": []}', "")

    scanner = PipAuditScanner()
    scanner.tool_path = "pip-audit"
    monkeypatch.setattr(scanner_proc, "run", run)
    problems = start_collecting()
    await scanner.scan(str(tmp_path))
    assert [text for _, text in seen] == ["flask==1.0\n", "Django==3.2.0\n"]
    assert all(
        {"--no-deps", "--disable-pip"} <= set(cmd) and str(tmp_path) not in str(cmd) for cmd, _ in seen
    )
    assert problems == ["pip-audit did not check 1 requirements that have no exact version"]


@pytest.mark.parametrize(
    ("details", "checked"),
    [({}, False), ({"syft": {"status": "failed"}}, False), ({"syft": {"status": "success"}}, True)],
)
def test_no_license_score_without_a_license_scan(details, checked):
    assert _licenses_checked(SimpleNamespace(scanner_details=details)) is checked
