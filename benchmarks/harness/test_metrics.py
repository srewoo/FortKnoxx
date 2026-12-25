"""Unit tests for scorecard computation and case mapping. No datasets needed."""

from __future__ import annotations

from pathlib import Path

from .ground_truth import DATASET_SPECS
from .metrics import compute_metrics, overall, render_summary
from .measure import split_by_case


def _gt(case_id, cwe, vuln=True):
    return {"case_id": case_id, "cwe": cwe, "is_vulnerable": vuln, "dataset": "test"}


def _pred(case_id, scanner, cwe):
    return {"case_id": case_id, "scanner": scanner, "cwe": cwe}


def _by_family(preds, gt, scanner="s1"):
    return {m.cwe_family: m for m in compute_metrics(preds, gt) if m.scanner == scanner}


def test_should_score_perfect_detector_as_perfect_when_all_cases_hit():
    gt = [_gt("a", "CWE-89"), _gt("b", "CWE-79")]
    fams = _by_family([_pred("a", "s1", "CWE-89"), _pred("b", "s1", "CWE-79")], gt)
    assert fams["injection.sql"].precision == 1.0
    assert fams["injection.sql"].recall == 1.0
    assert fams["xss"].f1 == 1.0


def test_should_emit_no_rows_when_no_scanner_reported_anything():
    assert compute_metrics([], [_gt("a", "CWE-89")]) == []


def test_should_count_fn_and_off_target_when_wrong_cwe_on_vulnerable_case():
    fams = _by_family([_pred("a", "s1", "CWE-79")], [_gt("a", "CWE-89")])
    assert fams["injection.sql"].fn == 1
    assert fams["injection.sql"].off_target == 1
    assert "xss" not in fams  # unrelated finding is not an FP under scorecard rules


def test_should_count_fp_when_benign_case_reported_with_its_own_family():
    fams = _by_family([_pred("a", "s1", "CWE-89")], [_gt("a", "CWE-89", vuln=False), _gt("b", "CWE-89")])
    assert fams["injection.sql"].fp == 1
    assert fams["injection.sql"].fn == 1


def test_should_count_tn_under_the_case_family_when_benign_case_is_clean():
    gt = [_gt("a", "CWE-89", vuln=False), _gt("b", "CWE-79")]
    fams = _by_family([_pred("b", "s1", "CWE-79")], gt)
    assert fams["injection.sql"].tn == 1
    assert fams["injection.sql"].youden == 0.0


def test_should_match_zero_padded_and_descriptive_cwe_spellings():
    gt = [_gt("a", "CWE-020"), _gt("b", "CWE-89")]
    preds = [_pred("a", "s1", "20"), _pred("b", "s1", "CWE-89: Improper Neutralization")]
    totals = overall(compute_metrics(preds, gt))
    assert totals[0].tp == 2


def test_should_not_confuse_weak_hash_with_weak_random():
    fams = _by_family([_pred("a", "s1", "CWE-330")], [_gt("a", "CWE-328")])
    assert fams["crypto.weak_hash"].fn == 1


def test_should_map_security_eval_paths_to_dataset_ids(tmp_path: Path):
    f = tmp_path / "CWE-020" / "author_1.py"
    f.parent.mkdir()
    f.write_text("x = 1\n")
    preds = [{"file": str(f), "scanner": "s1", "cwe": "CWE-20"}, {"file": str(tmp_path / "other.py"), "scanner": "s1"}]
    mapped, rest = split_by_case(preds, tmp_path, "security_eval", {"CWE-020_author_1.py"})
    assert [p["case_id"] for p in mapped] == ["CWE-020_author_1.py"]
    assert [p["file"] for p in rest] == [str(tmp_path / "other.py")]


def test_should_map_owasp_paths_by_stem():
    assert DATASET_SPECS["owasp_benchmark"].case_id_for(Path("x/BenchmarkTest00042.java")) == "BenchmarkTest00042"


def test_should_render_overall_and_family_tables():
    gt = [_gt("a", "CWE-89"), _gt("b", "CWE-89", vuln=False)]
    md = render_summary(compute_metrics([_pred("a", "s1", "CWE-89")], gt), dataset="unit-test")
    assert md.startswith("# Benchmark — unit-test")
    assert "## Overall" in md and "## Per CWE family" in md
    assert "| s1 | ALL | 1 | 0 | 0 | 1 |" in md


def test_should_group_juliet_multifile_parts_into_one_testcase():
    from .juliet import testcase_id

    assert testcase_id("CWE89_SQL_Injection__connect_tcp_executeBatch_52b") == "CWE89_SQL_Injection__connect_tcp_executeBatch_52"
    assert testcase_id("CWE89_SQL_Injection__connect_tcp_executeBatch_01") == "CWE89_SQL_Injection__connect_tcp_executeBatch_01"


def test_unique_true_positives_counts_cases_no_other_engine_found():
    from benchmarks.harness.uniqueness import unique_true_positives

    truth = [
        {"case_id": "a", "cwe": "CWE-89", "is_vulnerable": True},
        {"case_id": "b", "cwe": "CWE-89", "is_vulnerable": True},
        {"case_id": "c", "cwe": "CWE-89", "is_vulnerable": False},
    ]
    preds = [
        {"scanner": "fortknoxx", "engine": "semgrep", "case_id": "a", "cwe": "CWE-89"},
        {"scanner": "fortknoxx", "engine": "dataflow", "case_id": "a", "cwe": "CWE-89"},
        {"scanner": "fortknoxx", "engine": "dataflow", "case_id": "b", "cwe": "CWE-89"},
        {"scanner": "fortknoxx", "engine": "semgrep", "case_id": "c", "cwe": "CWE-89"},  # FP, not a TP
        {"scanner": "fortknoxx", "engine": "semgrep", "case_id": "b", "cwe": "CWE-79"},  # wrong family
        {"scanner": "semgrep", "case_id": "b", "cwe": "CWE-89"},  # raw view is ignored
    ]
    assert unique_true_positives(preds, truth) == {
        "dataflow": {"tp": 2, "unique": 1},
        "semgrep": {"tp": 1, "unique": 0},
    }
