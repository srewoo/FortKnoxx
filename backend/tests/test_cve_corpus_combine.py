"""One figure from several runs, without letting a rerun pick the better result."""

from __future__ import annotations

import json
from dataclasses import asdict

import pytest

# The fixtures module puts the repository root on sys.path, so it is imported first.
# isort: off
from tests.cve_corpus_fixtures import ROOT  # noqa: F401 - puts the repository on sys.path
from benchmarks.cve_corpus.combine import CombineError, combine
from benchmarks.cve_corpus.score import Outcome
# isort: on

HIT = Outcome(in_range=True, same_file=True, fixed_in_range=False, fixed_same_file=False)
MISS = Outcome(in_range=False, same_file=False, fixed_in_range=False, fixed_same_file=False)
FAILED = Outcome(failure="semgrep: could not check a.py: Timeout")


def _run(tmp_path, name, outcomes, **header):
    base = {
        "timestamp": name,
        "manifest_revision": "abc",
        "semgrep_rules": "p/x",
        "git_commit": "c0ffee",
        "git_dirty": False,
        "scanner_code": "s1",
        "scorer_code": "j1",
        "tools": {"semgrep": "1.0"},
        "entries_expected": len(outcomes),
        "manifest_entries": 3,
    }
    entries = [
        {"id": i, "language": "python", "outcomes": {"semgrep": asdict(o)}} for i, o in outcomes.items()
    ]
    out = tmp_path / name
    out.mkdir()
    (out / "results.json").write_text(json.dumps({**base, **header, "entries": entries}))
    return out


def _read(out):
    return json.loads((out / "results.json").read_text())


def test_should_add_up_runs_over_different_entries(tmp_path):
    first = _run(tmp_path, "a", {"E1": HIT})
    second = _run(tmp_path, "b", {"E2": MISS}, tools={"semgrep": "1.0", "go": "1.2"})
    combine([first, second], tmp_path / "all")
    result = _read(tmp_path / "all")
    assert result["summary"]["all/semgrep"]["recall"] == 0.5
    assert result["tools"] == {"go": "1.2", "semgrep": "1.0"}
    assert result["combined_from"] == ["a", "b"]
    assert "Unfinished run: 2 of 3 entries" in (tmp_path / "all" / "results.md").read_text()


def test_should_replace_a_failed_outcome_with_a_later_rerun(tmp_path):
    first = _run(tmp_path, "a", {"E1": FAILED})
    combine([first, _run(tmp_path, "b", {"E1": HIT})], tmp_path / "all")
    assert _read(tmp_path / "all")["summary"]["all/semgrep"]["in_range"] == 1


@pytest.mark.parametrize("later", [HIT, FAILED])
def test_should_never_replace_a_measured_outcome(tmp_path, later):
    first = _run(tmp_path, "a", {"E1": MISS})
    combine([first, _run(tmp_path, "b", {"E1": later})], tmp_path / "all")
    summary = _read(tmp_path / "all")["summary"]["all/semgrep"]
    assert (summary["scored"], summary["in_range"], summary["failed"]) == (1, 0, 0)


@pytest.mark.parametrize(
    "header",
    [
        {"manifest_revision": "def"},
        {"semgrep_rules": "p/y"},
        {"tools": {"semgrep": "2.0"}},
        {"git_commit": "d00d"},
        {"git_dirty": True},
        {"scanner_code": "s2"},
        {"scanner_code": None},
        {"scorer_code": "j2"},
        {"scorer_code": None},
    ],
)
def test_should_refuse_runs_that_are_not_comparable(tmp_path, header):
    first = _run(tmp_path, "a", {"E1": HIT})
    with pytest.raises(CombineError):
        combine([first, _run(tmp_path, "b", {"E2": HIT}, **header)], tmp_path / "all")


# A rerun whose failed side now works must not replace the side that was measured.
FIX_SIDE_FAILED = Outcome(in_range=False, same_file=False, failure="gosec: did not load")
SCAN_SIDE_FAILED = Outcome(fixed_in_range=False, fixed_same_file=False, failure="semgrep: Timeout")


def _merged(tmp_path, first, later):
    combine([_run(tmp_path, "a", {"E1": first}), _run(tmp_path, "b", {"E1": later})], tmp_path / "all")
    return _read(tmp_path / "all")["entries"][0]["outcomes"]["semgrep"]


def test_should_take_only_the_fix_side_from_a_rerun_when_the_miss_was_measured(tmp_path):
    outcome = _merged(tmp_path, FIX_SIDE_FAILED, HIT)
    assert outcome == asdict(MISS)


def test_should_fill_each_side_from_the_first_run_that_measured_it(tmp_path):
    later = Outcome(in_range=True, same_file=True, failure="gosec: did not load")
    outcome = _merged(tmp_path, SCAN_SIDE_FAILED, later)
    assert outcome == asdict(HIT)


def test_should_keep_the_reason_while_a_side_is_still_unmeasured(tmp_path):
    outcome = _merged(tmp_path, FIX_SIDE_FAILED, FAILED)
    assert outcome == asdict(FIX_SIDE_FAILED)


def test_should_order_runs_by_when_they_ran_not_by_how_they_were_listed(tmp_path):
    first = _run(tmp_path, "a", {"E1": MISS})
    combine([_run(tmp_path, "b", {"E1": HIT}), first], tmp_path / "all")
    result = _read(tmp_path / "all")
    assert result["summary"]["all/semgrep"]["in_range"] == 0
    assert result["combined_from"] == ["a", "b"]


def _a_and_c(tmp_path):
    combine([_run(tmp_path, "a", {"E1": FAILED}), _run(tmp_path, "c", {"E1": HIT})], tmp_path / "ac")
    return tmp_path / "ac"


@pytest.mark.parametrize("listed_first", [True, False])
def test_should_refuse_a_run_made_between_the_parts_of_a_combined_one(tmp_path, listed_first):
    # The combined run no longer says which figure came from "a" and which from "c".
    pair = [_a_and_c(tmp_path), _run(tmp_path, "b", {"E1": MISS})]
    with pytest.raises(CombineError, match="original runs"):
        combine(pair if listed_first else pair[::-1], tmp_path / "all")


def test_should_add_a_run_made_between_when_it_shares_no_entry(tmp_path):
    combine([_run(tmp_path, "b", {"E2": MISS}), _a_and_c(tmp_path)], tmp_path / "all")
    assert _read(tmp_path / "all")["combined_from"] == ["a", "b", "c"]
