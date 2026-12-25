"""Gitignored files, TypeScript, unbuilt Java, unparsable IaC, Bandit LOW and Pylint's cap."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from scanners import spotbugs_scanner
from scanners.bandit_scanner import BanditScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.osv_scanner import OSVScanner
from scanners.quality import pylint_scanner
from services.scan_pipeline import tracking
from services.scan_pipeline.core_runners import run_checkov_scan
from services.scan_state import derive_terminal_status, scanner_runs_from_details
from utils import scanner_proc
from utils.scanner_health import ScanExecutionReport

from .helpers import needs, run, write

TS = "const x: string = '1';\neval(x);\n"


def _names(found, repo):
    return sorted({str(f["file_path"]).split(f"{repo.name}/")[-1] for f in found})


@needs("eslint")
def test_eslint_scans_tracked_files_that_gitignore_lists(tmp_path):
    repo = write(tmp_path / "repo", {".gitignore": "new.js\n", "new.js": "eval(a);\n", "m.mjs": "eval(a);\n"})
    found, _, _ = run(ESLintSecurityScanner().scan, str(repo))
    assert _names(found, repo) == ["m.mjs", "new.js"]


@needs("eslint")
def test_eslint_honours_eslintignore_but_not_package_json(tmp_path):
    files = {
        ".eslintignore": "a.js\n",
        "package.json": '{"eslintIgnore": ["b.js"]}',
        "a.js": "eval(a);\n",
        "b.js": "eval(a);\n",
        "dist/c.js": "eval(a);\n",
    }
    repo = write(tmp_path / "repo", files)
    found, _, _ = run(ESLintSecurityScanner().scan, str(repo))
    assert _names(found, repo) == ["b.js", "dist/c.js"]


@needs("eslint")
def test_typescript_without_a_parser_is_a_named_gap(tmp_path, monkeypatch):
    monkeypatch.setattr("scanners.eslint_run.ts_parser", lambda _modules: None)
    repo = write(tmp_path / "repo", {"a.ts": TS, "b.ts": TS, "c.js": "eval(a);\n"})
    found, problems, _ = run(ESLintSecurityScanner().scan, str(repo))
    assert _names(found, repo) == ["c.js"]
    assert len(problems) == 1 and "2 files" in problems[0] and "TypeScript parser" in problems[0]


@needs("eslint")
def test_typescript_is_analysed_with_a_parser(tmp_path, monkeypatch):
    modules = Path(__file__).resolve().parents[3] / "frontend/node_modules"
    parser = modules / "react-scripts/node_modules/@typescript-eslint/parser/dist/index.js"
    if not parser.is_file():
        pytest.skip("no TypeScript parser to test with")
    monkeypatch.setattr("scanners.eslint_run.ts_parser", lambda _modules: str(parser))
    repo = write(tmp_path / "repo", {"a.ts": TS})
    found, problems, _ = run(ESLintSecurityScanner().scan, str(repo))
    assert _names(found, repo) == ["a.ts"] and not problems


@needs("osv-scanner")
def test_osv_reads_a_tracked_lockfile_that_gitignore_lists(tmp_path):
    repo = write(tmp_path, {".gitignore": "sub/\n", "sub/requirements.txt": "django==2.0.0\n"})
    (repo / ".git").mkdir()
    captured: list[str] = []

    async def fake(*cmd, **_):
        captured.extend(cmd)
        raise OSError("not run")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scanner_proc, "create_subprocess_exec", fake)
        with pytest.raises(RuntimeError, match="not run"):
            run(OSVScanner().scan, str(repo))
    assert "--no-ignore" in captured


def test_bandit_collects_low_severity_and_reports_unreadable_files(tmp_path):
    repo = write(tmp_path, {"a.py": "password = 'hunter2secret'\n", "broken.py": "def (:\n"})
    found, problems, _ = run(BanditScanner().scan, str(repo))
    assert [f["severity"] for f in found] == ["low"]
    assert any("broken.py" in p for p in problems), problems


def test_pylint_analyses_every_file(tmp_path):
    repo = write(tmp_path, {f"m{i:03}.py": "import os\n" for i in range(150)})
    found, problems, notes = run(pylint_scanner.PylintScanner().scan, str(repo))
    assert len({f["file_path"] for f in found}) == 150 and not problems and not notes


def test_pylint_out_of_time_says_so_without_failing(tmp_path, monkeypatch):
    monkeypatch.setattr(pylint_scanner, "BATCH_FILES", 2)
    monkeypatch.setattr(pylint_scanner, "BUDGET_S", 0)
    repo = write(tmp_path, {f"m{i}.py": "import os\n" for i in range(5)})
    _, problems, notes = run(pylint_scanner.PylintScanner().scan, str(repo))
    assert not problems
    assert notes == ["pylint checked 2 of 5 files: its time budget of 0 seconds was used up"]


def _tracked(name, func):
    report = ScanExecutionReport(scan_id="s")
    asyncio.run(tracking.run_scanner_with_tracking(name, func, report))
    return report.scanner_details


def test_spotbugs_on_unbuilt_source_is_not_run(tmp_path, monkeypatch):
    repo = write(tmp_path, {"src/A.java": "class A {}\n"})
    monkeypatch.setattr(spotbugs_scanner, "_is_spotbugs_installed", lambda: True)
    details = _tracked("spotbugs", lambda: spotbugs_scanner.scan(str(repo)))
    assert details["spotbugs"]["status"] == "not_run"
    (run_record,) = scanner_runs_from_details(details)
    assert run_record["status"] == "not_run" and "compiled" in run_record["error"]
    # Beside an engine that did run: a scan where nothing ran at all is failed, not partial.
    ran = {**details, "semgrep": {"status": "success"}}
    state, reasons = derive_terminal_status(ran, required_scanners=("spotbugs",))
    assert state.value == "partial" and reasons


def test_spotbugs_without_java_has_nothing_to_check(tmp_path, monkeypatch):
    repo = write(tmp_path, {"a.py": "x = 1\n"})
    monkeypatch.setattr(spotbugs_scanner, "_is_spotbugs_installed", lambda: True)
    assert _tracked("spotbugs", lambda: spotbugs_scanner.scan(str(repo)))["spotbugs"]["status"] == "success"


@needs("checkov")
def test_checkov_parsing_errors_make_the_run_partial(tmp_path):
    repo = write(tmp_path, {"infra/main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n'})
    _, problems, _ = run(run_checkov_scan, str(repo))
    assert len(problems) == 1 and "infra/main.tf" in problems[0]
