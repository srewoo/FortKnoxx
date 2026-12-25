"""A run in which an engine did not do its job is a failed run, not a low score."""

from __future__ import annotations

import pytest
from benchmarks.harness import scanners as scanners_mod

from .harness_support import make_dataset, result_of, run_cli, stub, table_of

REAL_SEMGREP = scanners_mod._semgrep_bin()


def assert_failed(code, out, tmp_path, capsys, needle: str) -> None:
    assert code != 0
    result = result_of(out)
    assert result["status"] == "failed"
    assert needle.lower() in result["reason"].lower()
    assert not result.get("metrics") and not result.get("overall")
    table = table_of(out)
    assert "FAILED" in table and "| Scanner |" not in table
    assert needle.lower() in capsys.readouterr().err.lower()
    assert not (tmp_path / "repo" / "docs" / "benchmarks" / "latest.md").exists()


@pytest.mark.skipif(REAL_SEMGREP is None, reason="semgrep not installed")
def test_should_fail_when_the_rule_registry_refuses_connections(tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "1")
    monkeypatch.setenv("SEMGREP_URL", "http://127.0.0.1:9")
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx,semgrep")
    assert_failed(code, out, tmp_path, capsys, "semgrep")


@pytest.mark.parametrize(
    "body", ["exit 2", "echo 'not json'", 'echo \'{"results": [], "errors": []}\'; exit 2']
)
def test_should_fail_when_semgrep_errors_or_prints_nothing_usable(body, tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    monkeypatch.setenv("FORTKNOXX_SEMGREP_BIN", stub(tmp_path / "semgrep", body))
    code, out = run_cli(tmp_path, monkeypatch, "semgrep,bandit")
    assert_failed(code, out, tmp_path, capsys, "semgrep")


def test_should_fail_when_semgrep_is_missing(tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    monkeypatch.setattr(scanners_mod, "_semgrep_bin", lambda: None)
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx")
    assert_failed(code, out, tmp_path, capsys, "not installed")


def test_should_fail_when_semgrep_times_out(tmp_path, monkeypatch, capsys):
    import subprocess

    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired("semgrep", 1)

    make_dataset(tmp_path, monkeypatch)
    monkeypatch.setattr(scanners_mod, "run_semgrep", slow)
    monkeypatch.setattr(scanners_mod, "_semgrep_bin", lambda: "semgrep")
    code, out = run_cli(tmp_path, monkeypatch, "semgrep")
    assert_failed(code, out, tmp_path, capsys, "timed out")


@pytest.mark.parametrize("body", ["exit 3", "echo boom", "echo '{}'", ":"])
def test_should_fail_when_bandit_errors_or_prints_nothing_usable(body, tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    monkeypatch.setattr(scanners_mod, "_find_bin", lambda *a, **k: stub(tmp_path / "bandit", body))
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert_failed(code, out, tmp_path, capsys, "bandit")


def test_should_fail_when_gosec_cannot_build_the_go_code(tmp_path, monkeypatch, capsys):
    if scanners_mod._find_bin(("gosec",), (scanners_mod._BACKEND / ".tools" / "bin",)) is None:
        pytest.skip("gosec not installed")
    root = make_dataset(tmp_path, monkeypatch)
    (root / "go.mod").write_text("module x\n\ngo 1.22\n")
    (root / "broken.go").write_text("package x\nfunc f( {\n")
    code, out = run_cli(tmp_path, monkeypatch, "gosec")
    assert_failed(code, out, tmp_path, capsys, "gosec")


def test_should_fail_when_a_requested_dataset_is_not_fetched(tmp_path, monkeypatch, capsys):
    from benchmarks.harness.ground_truth import DATASET_SPECS, DatasetSpec

    spec = DatasetSpec("go_suite", ".", lambda p: p.stem, root=tmp_path / "absent")
    monkeypatch.setitem(DATASET_SPECS, "go_suite", spec)
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert_failed(code, out, tmp_path, capsys, "fetch")


def test_should_fail_when_a_scanner_name_is_unknown(tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    code, out = run_cli(tmp_path, monkeypatch, "bandit,semgerp")
    assert_failed(code, out, tmp_path, capsys, "semgerp")


def test_should_fail_when_no_requested_scanner_applies(tmp_path, monkeypatch, capsys):
    make_dataset(tmp_path, monkeypatch)
    code, out = run_cli(tmp_path, monkeypatch, "gosec")
    assert_failed(code, out, tmp_path, capsys, "no Go files")


def test_should_show_a_working_scanner_that_found_nothing(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch, {"a": ("CWE-89", True, "x = 1\n")})
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert code == 0
    assert "| bandit | ALL | 0 | 0 | 1 | 0 |" in table_of(out)
    engines = {e["name"]: e["status"] for e in result_of(out)["engines"]}
    assert engines == {"bandit": "completed"}


def test_should_report_files_bandit_could_not_parse_as_partial(tmp_path, monkeypatch):
    make_dataset(
        tmp_path, monkeypatch, {"a": ("CWE-89", True, "x = 1\n"), "b": ("CWE-89", True, "def f(:\n")}
    )
    code, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert code == 0
    (engine,) = result_of(out)["engines"]
    assert engine["status"] == "partial" and "b.py" in engine["warnings"][0]


def test_should_keep_a_run_when_semgrep_only_gave_up_on_one_file():
    """Pins the message this relies on to what ``parse_semgrep_output`` really says."""
    from engines.sast_config import parse_semgrep_output
    from scanners.problems import start_collecting

    problems = start_collecting()
    errors = [{"type": "Timeout", "level": "warn", "path": "a.java", "message": "timeout"}]
    parse_semgrep_output(0, __import__("json").dumps({"results": [{"check_id": "r"}], "errors": errors}))
    fatal, gave_up = scanners_mod.split_problems(problems)
    assert fatal == [] and len(gave_up) == 1
