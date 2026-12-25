"""Soundness check, strict precision and wildcard answer-key entries."""

from __future__ import annotations

import pytest
from benchmarks.dast import score as dast
from benchmarks.harness import scanners as scanners_mod
from benchmarks.harness.metrics import compute_metrics, overall, render_summary

from .harness_support import CASES, make_dataset, result_of, run_cli, table_of


def _semgrep_stub(monkeypatch, rows):
    """Semgrep's findings as given; the real verifier and detector run on the real files."""

    def fake(binary, target, **kwargs):
        return [
            {
                "path": f"{target}/{name}",
                "start": {"line": line},
                "end": {"line": line},
                "check_id": "r",
                "extra": {"metadata": {"cwe": [cwe]}},
            }
            for name, line, cwe in rows
        ], []

    monkeypatch.setattr(scanners_mod, "run_semgrep", fake)
    monkeypatch.setattr(scanners_mod, "_semgrep_bin", lambda: "semgrep")


def test_should_count_vulnerable_cases_the_pipeline_removed(tmp_path, monkeypatch, capsys):
    # A constant command is provably safe, so the verifier refutes it; labelling it
    # vulnerable stands in for a verifier that wrongly hides a true positive.
    cases = {"cmd": ("CWE-78", True, "import os\ndef h():\n    os.system('ls')\n")}
    make_dataset(tmp_path, monkeypatch, cases)
    _semgrep_stub(monkeypatch, [("cmd.py", 3, "CWE-78")])
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx,semgrep")
    assert code == 0
    assert result_of(out)["soundness"] == {"checked": True, "violations": 1, "case_ids": ["cmd"]}
    assert "Soundness" in table_of(out) and "cmd" in table_of(out)
    assert "cmd" in capsys.readouterr().out


def test_should_count_no_violation_when_the_finding_is_kept(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    _semgrep_stub(monkeypatch, [("sql_bad.py", 8, "CWE-89")])
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx")
    assert code == 0
    assert result_of(out)["soundness"] == {"checked": True, "violations": 0, "case_ids": []}


def test_should_say_soundness_was_not_checked_without_the_pipeline(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    _semgrep_stub(monkeypatch, [("sql_bad.py", 8, "CWE-89")])
    code, out = run_cli(tmp_path, monkeypatch, "semgrep")
    assert code == 0
    assert result_of(out)["soundness"]["checked"] is False


def test_should_report_precision_both_ways(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch, CASES | {"helper": ("CWE-89", False, "x = 1\n")})
    (tmp_path / "ds" / "unlabelled.py").write_text("x = 1\n")
    rows = [
        ("sql_bad.py", 8, "CWE-89"),
        ("sql_bad.py", 8, "CWE-79"),  # other family on a labelled case
        ("sql_bad.py", 7, None),  # no weakness class at all
        ("unlabelled.py", 1, "CWE-89"),
    ]
    _semgrep_stub(monkeypatch, rows)
    code, out = run_cli(tmp_path, monkeypatch, "semgrep")
    assert code == 0
    (row,) = result_of(out)["overall"]
    assert row["precision"] == 1.0
    assert row["precision_strict"] == 0.25
    assert (row["off_target"], row["unclassified"], row["unlabelled"]) == (1, 1, 1)
    table = table_of(out)
    assert "Precision (scorecard)" in table and "Precision (strict)" in table


def test_should_count_needs_review_findings_against_strict_precision_only():
    truth = [{"case_id": "a", "cwe": "CWE-89", "is_vulnerable": True}]
    preds = [
        {"scanner": "s", "case_id": "a", "cwe": "CWE-89"},
        {"scanner": "s", "case_id": "a", "cwe": "CWE-79", "needs_review": True},
    ]
    (row,) = overall(compute_metrics(preds, truth))
    assert row.precision == 1.0 and row.precision_strict == 0.5 and row.needs_review == 1


def test_should_note_that_a_positive_only_dataset_makes_precision_trivial():
    truth = [{"case_id": "a", "cwe": "CWE-89", "is_vulnerable": True}]
    preds = [{"scanner": "s", "case_id": "a", "cwe": "CWE-89"}]
    assert "by construction" in render_summary(compute_metrics(preds, truth), dataset="d")


@pytest.fixture
def truth(monkeypatch):
    spec = {
        "tier_a": [{"id": "cors", "route": "*", "cwe": ["CWE-942"]}],
        "tier_b": [{"id": "idor", "route": "GET /users/{id}", "cwe": ["CWE-639"]}],
        "also_true": [],
    }
    monkeypatch.setattr(dast, "load_truth", lambda app: spec)


def test_should_flag_wildcard_entries_and_count_review_findings(truth):
    findings = [
        {"method": "GET", "file_path": "/anything", "cwe": "CWE-942"},
        {"method": "GET", "file_path": "/users/1", "cwe": "CWE-639"},
        {"method": "GET", "file_path": "/noise", "cwe": "CWE-89", "triage_tier": "needs_review"},
        {"method": "GET", "file_path": "/noise2", "cwe": "CWE-89", "triage_tier": "needs_review"},
    ]
    report = dast.score("app", findings)
    assert report["precision_strict"] == 1.0  # the figure as computed until now
    assert report["precision_all_findings"] == 0.5
    assert report["precision_without_wildcards"] == 0.5
    assert report["wildcard_entries"] == ["cors"]
    assert report["tier_a"]["hit_by_wildcard"] == ["cors"]
    assert report["tier_b"]["hit_by_wildcard"] == []
