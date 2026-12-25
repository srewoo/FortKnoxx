"""Scoring of the real-CVE corpus: pure logic, no scanners and no network."""

from __future__ import annotations

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import ROOT  # noqa: F401 - puts the repository on sys.path
from benchmarks.cve_corpus.score import Outcome, Run, score_entry, summarise, translate
# isort: on


FLAW = {"file": "src/app.py", "lines": [(10, 12)], "cwes": ["CWE-89"]}


def _finding(line: int, cwe: str = "CWE-89", file: str = "src/app.py", end: int | None = None):
    return {"file": file, "line": line, "end_line": end, "cwe": cwe}


def _score(vuln: list[dict], fixed: list[dict], hunks=()) -> Outcome:
    return score_entry(**FLAW, vulnerable=Run(vuln), fixed=Run(fixed), hunks=list(hunks))


def test_should_count_detection_only_inside_the_flaw_range():
    assert _score([_finding(11)], []).in_range is True
    outside = _score([_finding(40)], [])
    assert (outside.in_range, outside.same_file) == (False, True)


def test_should_overlap_a_multi_line_finding_with_the_range():
    assert _score([_finding(5, end=10)], []).in_range is True
    assert _score([_finding(5, end=9)], []).in_range is False


def test_should_ignore_another_family_and_another_file():
    assert _score([_finding(11, cwe="CWE-79")], []).same_file is False
    assert _score([_finding(11, file="src/other.py")], []).same_file is False
    assert _score([_finding(11, cwe=None)], []).same_file is False


def test_should_treat_code_and_template_injection_as_one_family():
    outcome = score_entry(
        file="a.py",
        lines=[(1, 1)],
        cwes=["CWE-95"],
        vulnerable=Run([_finding(1, "CWE-94", "a.py")]),
        fixed=Run([]),
        hunks=[],
    )
    assert outcome.in_range is True


def test_should_report_a_false_alarm_at_the_translated_line():
    # Two lines added above the flaw move it from 10-12 to 12-14.
    hunks = [(3, 0, 4, 2)]
    assert _score([_finding(11)], [_finding(13)], hunks).fixed_in_range is True
    assert _score([_finding(11)], [_finding(10)], hunks).fixed_in_range is False


def test_should_not_report_a_false_alarm_when_the_flawed_lines_were_deleted():
    outcome = _score([_finding(11)], [_finding(9)], [(10, 3, 9, 0)])
    assert outcome.fixed_in_range is False
    assert outcome.fixed_same_file is True


def test_should_map_a_rewritten_line_to_its_replacement():
    assert translate((10, 12), [(10, 3, 10, 6)]) == (10, 15)
    assert translate((10, 12), [(20, 1, 20, 1)]) == (10, 12)
    assert translate((10, 12), [(10, 3, 9, 0)]) is None


def test_should_never_turn_an_engine_failure_into_a_miss():
    outcome = score_entry(**FLAW, vulnerable=Run([], failure="semgrep: timed out"), fixed=Run([]), hunks=[])
    assert outcome.in_range is None and outcome.same_file is None
    assert outcome.failure == "semgrep: timed out"


def test_should_keep_the_detection_when_only_the_fixed_run_failed():
    outcome = score_entry(**FLAW, vulnerable=Run([_finding(11)]), fixed=Run([], failure="boom"), hunks=[])
    assert outcome.in_range is True
    assert outcome.fixed_in_range is None
    assert outcome.failure == "boom"


def test_should_leave_failed_runs_out_of_the_recall_denominator():
    rows = [
        ("python", "semgrep", _score([_finding(11)], [_finding(11)])),
        ("python", "semgrep", _score([], [])),
        ("python", "semgrep", Outcome(failure="semgrep: not installed")),
    ]
    totals = summarise(rows)[("python", "semgrep")]
    assert (totals.entries, totals.scored, totals.in_range, totals.failed) == (3, 2, 1, 1)
    assert (totals.fixed_scored_of_detected, totals.still_reported) == (1, 1)
    assert summarise(rows)[("all", "semgrep")].entries == 3
    assert totals.recall == 0.5
    assert summarise([("go", "semgrep", Outcome(failure="x"))])[("go", "semgrep")].recall is None
