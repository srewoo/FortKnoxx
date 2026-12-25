"""The gate says in one word whether it passed, failed, or could not be decided."""

from __future__ import annotations

from services.release_gate import evaluate_gate

DONE = {"id": "s1", "status": "completed"}
HIGH = {"id": "f1", "title": "SQL injection", "severity": "high"}
WIDENED = {
    "widened": [{"endpoint": "GET /orders/{id}", "role": "other_user"}],
    "narrowed": [],
    "new_outsider_access": [],
}


def test_should_report_passed_when_nothing_blocks():
    gate = evaluate_gate(DONE, [])
    assert gate["passed"] is True
    assert gate["outcome"] == "passed"


def test_should_report_failed_when_a_finding_breaches_policy():
    gate = evaluate_gate(DONE, [HIGH])
    assert gate["outcome"] == "failed"


def test_should_report_failed_when_access_widened():
    assert evaluate_gate(DONE, [], access=WIDENED)["outcome"] == "failed"


def test_should_report_undecided_when_only_the_scan_did_not_finish():
    for status in ("partial", "failed", "timed_out", "cancelled", "running"):
        gate = evaluate_gate({"id": "s1", "status": status}, [])
        assert gate["passed"] is False
        assert gate["outcome"] == "undecided", status


def test_should_report_failed_when_an_unfinished_scan_also_has_a_breach():
    assert evaluate_gate({"id": "s1", "status": "partial"}, [HIGH])["outcome"] == "failed"


def test_should_never_report_passed_when_passed_is_false():
    for scan, findings, access in [
        ({"id": "s", "status": "partial"}, [], None),
        (DONE, [HIGH], None),
        (DONE, [], WIDENED),
    ]:
        gate = evaluate_gate(scan, findings, access=access)
        assert (gate["outcome"] == "passed") is gate["passed"]


def test_should_word_the_breach_reason_as_a_sentence():
    reason = evaluate_gate(DONE, [HIGH, {**HIGH, "id": "f2", "severity": "critical"}])["reasons"][0]
    assert reason == "2 findings at critical or high severity block this gate"
    assert not set("[]'=") & set(reason)


def test_should_word_one_breach_with_one_severity_in_the_singular():
    policy = {"fail_on_severities": ["critical"]}
    reason = evaluate_gate(DONE, [{**HIGH, "severity": "critical"}], policy=policy)["reasons"][0]
    assert reason == "1 finding at critical severity blocks this gate"
