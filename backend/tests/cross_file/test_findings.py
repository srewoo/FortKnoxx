"""Recorded engine reports -> findings: the trace, the dedupe and what may not leak."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanners.cross_file.findings import to_findings
from scanners.cross_file.report import parse
from scanners.problems import start_collecting

from .support import recorded

SINK = "src/main/java/app/UserRepo.java"
SOURCE = "src/main/java/app/UserController.java"


def _findings(raw: str, root: Path) -> list[dict]:
    return to_findings(parse(raw), root, "2.2.0")


def _spring() -> dict:
    return json.loads(recorded("spring_flow"))


def test_a_flow_becomes_a_finding_at_the_sink(tmp_path):
    (finding,) = _findings(recorded("spring_flow"), tmp_path)
    assert (finding["file_path"], finding["line_start"]) == (SINK, 13)
    assert finding["cwe"] == "CWE-89"
    assert finding["rule_id"] == finding["category"] == "spike-java-sqli"
    assert finding["dedup_key"] == "spike-java-sqli:13"
    assert finding["detected_by"] == "Opengrep cross-file"
    assert finding["dataflow"] == {"status": "confirmed", "engine": "opengrep-interfile/2.2.0"}


def test_the_trace_is_flattened_from_source_to_sink(tmp_path):
    (finding,) = _findings(recorded("spring_flow"), tmp_path)
    trace = finding["taint_trace"]
    assert trace[0]["kind"] == "source" and trace[0]["file_path"] == SOURCE
    assert trace[-1]["kind"] == "sink" and trace[-1]["file_path"] == SINK
    assert [s["file_path"].rsplit("/", 1)[1] for s in trace if s["kind"] == "sink_in_call"] == [
        "UserController.java",
        "UserServiceImpl.java",
    ]
    assert finding["cross_file"] is True
    assert finding["trace_elided"] == 0


def test_a_long_trace_keeps_both_ends_and_says_how_much_it_left_out(tmp_path):
    data = _spring()
    steps = data["results"][0]["extra"]["dataflow_trace"]
    data["results"][0]["extra"]["dataflow_trace"] = [steps[0], *[steps[1]] * 50, *steps[2:]]
    (finding,) = _findings(json.dumps(data), tmp_path)
    assert len(finding["taint_trace"]) == 30
    assert finding["trace_elided"] > 0
    assert finding["taint_trace"][0]["kind"] == "source"
    assert finding["taint_trace"][-1]["kind"] == "sink"


def test_steps_outside_the_checkout_are_dropped(tmp_path):
    outside = tmp_path / "outside"
    root = tmp_path / "repo"
    outside.mkdir()
    root.mkdir()
    (root / "linked").symlink_to(outside)
    data = _spring()
    steps = data["results"][0]["extra"]["dataflow_trace"]
    steps[0]["location"]["path"] = "linked/Secret.java"
    steps[1]["location"]["path"] = "../../etc/passwd"
    (finding,) = _findings(json.dumps(data), root)
    paths = {s["file_path"] for s in finding["taint_trace"]}
    assert not any("linked" in p or "passwd" in p for p in paths)


def test_a_result_outside_the_checkout_is_dropped_and_reported(tmp_path):
    data = _spring()
    data["results"][0]["path"] = "../elsewhere/A.java"
    problems = start_collecting()
    assert _findings(json.dumps(data), tmp_path) == []
    assert problems


def test_secrets_in_trace_code_are_masked_and_capped(tmp_path):
    data = _spring()
    secret = "sk_live_" + "9fQ2xLmZ7aPd4RtW8cVb1NyE"
    step = data["results"][0]["extra"]["dataflow_trace"][0]
    step["content"] = f'password = "{secret}" ' + "a" * 500
    data["results"][0]["extra"]["lines"] = f'query("{secret}")'
    (finding,) = _findings(json.dumps(data), tmp_path)
    assert secret not in json.dumps(finding)
    assert len(finding["taint_trace"][0]["code"]) <= 200


@pytest.mark.parametrize("shape", [{"unexpected": 1}, "text", [{"kind": "source"}]])
def test_an_unknown_trace_shape_keeps_the_finding_and_is_reported(tmp_path, shape):
    data = _spring()
    data["results"][0]["extra"]["dataflow_trace"] = shape
    problems = start_collecting()
    (finding,) = _findings(json.dumps(data), tmp_path)
    assert finding["taint_trace"] is None
    assert finding["cross_file"] is None
    assert problems


def test_one_finding_per_sink_line_and_weakness_with_the_shortest_trace(tmp_path):
    data = _spring()
    longer = data["results"][0]
    shorter = json.loads(json.dumps(longer))
    shorter["check_id"] = "rules.other-sql-rule"
    shorter["extra"]["dataflow_trace"] = [
        longer["extra"]["dataflow_trace"][0],
        {**longer["extra"]["dataflow_trace"][0], "kind": "sink"},
    ]
    data["results"].append(shorter)
    (finding,) = _findings(json.dumps(data), tmp_path)
    assert finding["rule_id"] == "other-sql-rule"


@pytest.mark.parametrize("word", ["nosem", "nosemgrep", "noopengrep"])
def test_a_mute_comment_at_the_sink_marks_the_finding(tmp_path, word):
    sink = tmp_path / SINK
    sink.parent.mkdir(parents=True)
    sink.write_text("\n" * 12 + f"statement.executeQuery(sql); // {word}\n")
    (finding,) = _findings(recorded("spring_flow"), tmp_path)
    assert finding["inline_suppressed"] is True
    assert word in finding["inline_suppression"]


def test_a_report_that_is_not_json_is_no_report():
    problems = start_collecting()
    assert parse("Segmentation fault") is None
    assert problems
