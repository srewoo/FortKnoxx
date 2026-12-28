"""An engine that did not say it checked the files cleanly is not a clean run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from benchmarks.harness import scanners as scanners_mod

from .harness_support import make_dataset, result_of, run_cli, stub, table_of

pytestmark = pytest.mark.usefixtures("stand_in_tools")
REAL_SEMGREP = scanners_mod._semgrep_bin()
ROW = {"check_id": "r", "path": "sql_bad.py", "start": {"line": 8}, "extra": {"metadata": {"cwe": "CWE-89"}}}


def _stub_semgrep(tmp_path, monkeypatch, code=0, *, rows=(ROW,), errors=(), scanned=("sql_bad.py",)):
    report = {"results": list(rows), "errors": list(errors), "paths": {"scanned": list(scanned)}}
    body = f"cat <<'JSON'\n{json.dumps(report)}\nJSON\nexit {code}"
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", stub(tmp_path / "semgrep", body))


def _semgrep(tmp_path, monkeypatch, code, **report):
    make_dataset(tmp_path, monkeypatch)
    _stub_semgrep(tmp_path, monkeypatch, code, **report)
    return run_cli(tmp_path, monkeypatch, "semgrep")


def _assert_failed(code, out, needle):
    assert code != 0
    result = result_of(out)
    assert result["status"] == "failed" and needle in result["reason"]
    assert "| Scanner |" not in table_of(out)


@pytest.mark.parametrize("exit_code", [2, 3, 7])
def test_should_fail_on_a_bad_exit_even_when_there_are_results(exit_code, tmp_path, monkeypatch):
    code, out = _semgrep(tmp_path, monkeypatch, exit_code)
    _assert_failed(code, out, f"exited {exit_code}")


def test_should_mark_partial_when_the_bad_exit_is_explained_by_single_files(tmp_path, monkeypatch):
    errors = [{"type": "Syntax error", "level": "warn", "path": "x.py", "message": "bad"}]
    code, out = _semgrep(tmp_path, monkeypatch, 2, errors=errors)
    assert code == 0
    (engine,) = result_of(out)["engines"]
    assert engine["status"] == "partial" and "x.py" in engine["warnings"][0]


def test_should_mark_partial_when_semgrep_warns_about_a_rule(tmp_path, monkeypatch):
    errors = [{"type": "Other", "level": "warn", "message": "rule r1 was skipped"}]
    code, out = _semgrep(tmp_path, monkeypatch, 0, errors=errors)
    assert code == 0
    (engine,) = result_of(out)["engines"]
    assert engine["status"] == "partial" and "r1 was skipped" in engine["warnings"][0]


def test_should_fail_when_semgrep_scanned_no_files(tmp_path, monkeypatch):
    code, out = _semgrep(tmp_path, monkeypatch, 0, rows=(), scanned=())
    _assert_failed(code, out, "scanned no files")


def test_should_fail_when_semgrep_does_not_say_what_it_scanned(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    body = 'echo \'{"results": [], "errors": []}\''
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", stub(tmp_path / "semgrep", body))
    code, out = run_cli(tmp_path, monkeypatch, "semgrep")
    _assert_failed(code, out, "which files")


@pytest.mark.skipif(REAL_SEMGREP is None, reason="semgrep not installed")
def test_should_fail_when_an_ignore_file_hides_every_file_from_real_semgrep(tmp_path, monkeypatch):
    root = make_dataset(tmp_path, monkeypatch)
    (root / ".semgrepignore").write_text("*.py\n")
    monkeypatch.chdir(root)
    code, out = run_cli(tmp_path, monkeypatch, "semgrep")
    _assert_failed(code, out, "scanned no files")


def test_should_show_warnings_of_the_engines_behind_the_product_row(tmp_path, monkeypatch):
    make_dataset(
        tmp_path, monkeypatch, {"a": ("CWE-89", True, "x = 1\n"), "b": ("CWE-89", True, "def f(:\n")}
    )
    # Stubbed so this also runs where Semgrep is not installed (the backend CI job).
    errors = [{"type": "Syntax error", "level": "warn", "path": "b.py", "message": "bad"}]
    _stub_semgrep(tmp_path, monkeypatch, errors=errors, scanned=("a.py", "b.py"))
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx")
    assert code == 0
    table = table_of(out)
    assert "Semgrep reported" in table and "b.py" in table


def _java_run(tmp_path, monkeypatch, broken: tuple[str, ...]):
    from engines.triage.dataflow.detector import JavaDetector

    root = make_dataset(tmp_path, monkeypatch, {"a": ("CWE-89", True, "x = 1\n")})
    for name in ("Good", "Bad"):
        (root / f"{name}.java").write_text(f"class {name} {{ void run() {{}} }}\n")
    real = JavaDetector.run_method

    def run_method(self, method):
        if Path(self.path).stem in broken:
            raise ValueError("boom")
        return real(self, method)

    monkeypatch.setattr(JavaDetector, "run_method", run_method)
    _stub_semgrep(tmp_path, monkeypatch, scanned=("a.py",), rows=())
    return run_cli(tmp_path, monkeypatch, "fortknoxx")


def test_should_mark_the_product_partial_when_the_java_detector_crashes_on_a_file(tmp_path, monkeypatch):
    code, out = _java_run(tmp_path, monkeypatch, ("Bad",))
    assert code == 0
    (engine,) = result_of(out)["engines"]
    assert engine["status"] == "partial"
    assert "1 of 2" in engine["warnings"][0] and "Bad.java" in engine["warnings"][0]
    assert "Bad.java" in table_of(out)


def test_should_fail_when_the_java_detector_crashes_on_every_file(tmp_path, monkeypatch):
    code, out = _java_run(tmp_path, monkeypatch, ("Good", "Bad"))
    _assert_failed(code, out, "every one of 2")


def test_should_leave_the_product_clean_when_the_java_detector_checks_every_file(tmp_path, monkeypatch):
    code, out = _java_run(tmp_path, monkeypatch, ())
    assert code == 0
    (engine,) = result_of(out)["engines"]
    assert engine["status"] == "completed"


def test_should_fail_when_gosec_checked_no_files(tmp_path, monkeypatch):
    if scanners_mod._find_bin(("gosec",), (scanners_mod._BACKEND / ".tools" / "bin",)) is None:
        pytest.skip("gosec not installed")
    root = make_dataset(tmp_path, monkeypatch)
    (root / "go.mod").write_text("module x\n\ngo 1.22\n")
    (root / "a.go").write_text("//go:build never\n\npackage x\n")
    code, out = run_cli(tmp_path, monkeypatch, "gosec")
    _assert_failed(code, out, "no files")


def test_should_fail_when_bandit_checked_no_files(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    report = {"results": [], "errors": [], "metrics": {"_totals": {}}}
    fake = stub(tmp_path / "bandit", f"echo '{json.dumps(report)}'")
    monkeypatch.setattr(scanners_mod, "_find_bin", lambda *a, **k: fake)
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    _assert_failed(code, out, "no files")
