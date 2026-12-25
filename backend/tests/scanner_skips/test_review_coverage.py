"""Files the first round still missed: dot files, .mts/.cts, .env, other JVM code."""

from __future__ import annotations

from pathlib import Path

import pytest

from engines.sast_config import run_semgrep
from scanners import spotbugs_scanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.problems import ScannerNotRun, start_collecting, start_notes
from services.scan_pipeline.core_runners import resolve_semgrep
from services.scan_state import derive_terminal_status

from .helpers import needs, run, write

SEMGREP = resolve_semgrep()
semgrep = pytest.mark.skipif(SEMGREP is None, reason="semgrep is not installed")
TOKEN = (
    "rules:\n- id: tok\n  pattern-regex: TOKENX\n  message: t\n  languages: [generic]\n  severity: ERROR\n"
)


def _names(found, repo):
    return sorted({str(f["file_path"]).split(f"{repo.name}/")[-1] for f in found})


def _semgrep(tmp_path, files, rule=TOKEN):
    repo = write(tmp_path / "repo", files)
    (tmp_path / "rule.yml").write_text(rule)
    problems, _ = start_collecting(), start_notes()
    results, _ = run_semgrep(SEMGREP, str(repo), configs=[str(tmp_path / "rule.yml")])
    return sorted(r["path"].removeprefix(f"{repo}/") for r in results), problems


@semgrep
def test_only_directories_are_excluded_never_files_of_the_same_name(tmp_path):
    files = [".env", "config/build", "dist", "venv", "vendor", "a.txt"]
    left_out = ["x/dist/q.txt", "y/vendor/z.txt", "z/.env/k.txt", "node_modules/p.txt"]
    paths, _ = _semgrep(tmp_path, {name: "TOKENX\n" for name in files + left_out})
    assert paths == sorted(files)


@semgrep
def test_an_unparsable_file_with_no_findings_does_not_crash(tmp_path):
    """Semgrep 1.160 gives this error a list as its type."""
    rule = "rules:\n- id: e\n  pattern: eval(...)\n  message: e\n  languages: [js]\n  severity: ERROR\n"
    paths, _ = _semgrep(tmp_path, {"a.js": "function f( {\n  eval(\n}\n"}, rule)
    assert paths == []


@needs("eslint")
def test_eslint_reads_mts_cts_and_dot_files(tmp_path, monkeypatch):
    modules = Path(__file__).resolve().parents[3] / "frontend/node_modules"
    parser = modules / "react-scripts/node_modules/@typescript-eslint/parser/dist/index.js"
    if not parser.is_file():
        pytest.skip("no TypeScript parser to test with")
    monkeypatch.setattr("scanners.eslint_run.ts_parser", lambda _modules: str(parser))
    typed = "const x: string = '1';\neval(x);\n"
    files = {"a.mts": typed, "b.cts": typed, ".hidden.js": "eval(a);\n", "s/.d/e.js": "eval(a);\n"}
    skipped = {".git/h.js": "eval(a);\n", ".yarn/releases/y.cjs": "eval(a);\n"}
    repo = write(tmp_path / "repo", {**files, **skipped})
    found, problems, _ = run(ESLintSecurityScanner().scan, str(repo))
    assert _names(found, repo) == sorted(files) and not problems


@needs("eslint")
def test_eslint_with_everything_ignored_did_not_run(tmp_path):
    repo = write(tmp_path / "repo", {".eslintignore": "**\n", "a.js": "eval(a);\n"})
    with pytest.raises(ScannerNotRun, match=".eslintignore"):
        run(ESLintSecurityScanner().scan, str(repo))


def _spotbugs(tmp_path, monkeypatch, files):
    analysed: list[str] = []

    async def fake(class_dir, _repo):
        analysed.append(class_dir)
        return []

    monkeypatch.setattr(spotbugs_scanner, "_is_spotbugs_installed", lambda: True)
    monkeypatch.setattr(spotbugs_scanner, "_scan_directory", fake)
    repo = write(tmp_path, files)
    return run(spotbugs_scanner.scan, str(repo))


@pytest.mark.parametrize("name", ["src/A.kt", "src/A.scala", "src/A.groovy", "src/A.JAVA"])
def test_unbuilt_jvm_source_is_not_run(tmp_path, monkeypatch, name):
    with pytest.raises(ScannerNotRun):
        _spotbugs(tmp_path, monkeypatch, {name: "class A {}\n"})


def test_a_stray_class_file_does_not_stand_for_the_source(tmp_path, monkeypatch):
    _, problems, _ = _spotbugs(tmp_path, monkeypatch, {"src/A.java": "class A {}\n", "lib/Old.class": "x"})
    assert len(problems) == 1 and "1 of 1" in problems[0] and "A.java" in problems[0]


def test_built_source_is_analysed_without_complaint(tmp_path, monkeypatch):
    files = {"src/A.java": "class A {}\n", "src/B.kt": "fun f() {}\n", "src/package-info.java": "\n"}
    built = {"target/classes/A.class": "x", "target/classes/BKt.class": "x"}
    _, problems, notes = _spotbugs(tmp_path, monkeypatch, {**files, **built})
    assert not problems and not notes


def test_a_required_scanner_that_did_not_run_says_not_run():
    details = {"spotbugs": {"status": "not_run"}}
    _, reasons = derive_terminal_status(details, required_scanners=("spotbugs",))
    assert reasons == [{"scanner": "spotbugs", "reason": "required_scanner_not_run"}]
