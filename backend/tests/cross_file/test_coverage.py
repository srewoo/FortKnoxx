"""What the engine says it did not do. Every recorded message comes from the real binary."""

from __future__ import annotations

import json

import pytest

from scanners.cross_file.coverage import assess
from scanners.cross_file.report import parse

from .support import recorded


def _assess(name: str, language: str = "java", files: tuple[str, ...] = ()):
    return assess(parse(recorded(name)), language, files)


def test_a_clean_run_has_no_gap():
    seen = assess(
        parse(recorded("spring_flow")), "java", tuple(json.loads(recorded("spring_flow"))["paths"]["scanned"])
    )
    assert (seen.gaps, seen.files_not_analysed, seen.unparsed_files, seen.depth_capped_rules) == (
        [],
        0,
        set(),
        [],
    )


def test_files_left_out_of_the_graph_are_a_gap():
    (gap,) = _assess("uncovered", "javascript").gaps
    assert "1 TypeScript file" in gap and "/repo" not in gap and "repo.ts" not in gap


@pytest.mark.parametrize(("name", "word"), [("out_of_memory", "memory"), ("rule_timeout", "time limit")])
def test_a_rule_that_ran_out_is_a_gap_naming_the_rule(name, word):
    gaps = _assess(name).gaps
    assert any(word in gap and "spike-" in gap for gap in gaps)


@pytest.mark.parametrize(("name", "language"), [("syntax_error", "python"), ("partial_parse", "java")])
def test_unparsed_files_are_counted_not_a_gap(name, language):
    seen = _assess(name, language)
    assert len(seen.unparsed_files) == 1
    assert seen.gaps == []


def test_a_depth_cap_is_recorded_not_a_gap():
    seen = _assess("depth_cap")
    assert seen.depth_capped_rules == ["spike-java-sqli"]
    assert seen.gaps == []


def test_an_engine_error_is_a_gap_without_the_engines_text():
    gaps = _assess("bad_rule", "python").gaps
    assert gaps and all("no_such_option" not in gap for gap in gaps)


def test_an_error_of_an_unknown_type_is_a_gap():
    data = json.loads(recorded("spring_flow"))
    data["errors"] = [{"type": "SomethingNew", "level": "warn", "message": "config not found"}]
    (gap,) = assess(parse(json.dumps(data)), "java", ()).gaps
    assert "SomethingNew" in gap and "not found" not in gap


def test_a_language_the_engine_did_not_follow_across_files_is_a_gap():
    data = json.loads(recorded("spring_flow"))
    data["interfile_languages_used"] = []
    assert any("Java" in gap for gap in assess(parse(json.dumps(data)), "java", ()).gaps)


def test_files_the_engine_silently_skipped_are_counted():
    seen = assess(parse(recorded("spring_flow")), "java", ("src/main/java/app/Huge.java",))
    assert seen.files_not_analysed == 1
    assert seen.gaps == []
