"""People's decisions come back on the next scan; noisy rules are demoted."""

from __future__ import annotations

import pytest

from engines.triage.evidence_gate import review_reason
from services.triage_memory import apply_decisions, load_decisions, rule_accuracy
from tests.api.memdb import MemDB

FALSE = {"triage_status": "false_positive", "triage_reason": "constant input"}


def _row(fingerprint, at="2026-01-01", scanner="gosec", rule="G101", **extra):
    base = {
        "repo_id": "r1",
        "fingerprint": fingerprint,
        "triage_updated_at": at,
        "detected_by": scanner,
        "rule_id": rule,
    }
    return {**base, **FALSE, **extra}


def _found(fingerprint, **extra):
    return {
        "fingerprint": fingerprint,
        "detected_by": "gosec",
        "rule_id": "G101",
        "line_start": 5,
        "code_snippet": "x",
        **extra,
    }


@pytest.mark.asyncio
async def test_only_the_latest_decision_of_this_repository_counts():
    db = MemDB()
    db.vulnerabilities.docs += [
        _row("a"),
        _row("a", at="2026-02-01", triage_status="open"),
        _row("b"),
        _row("c", repo_id="other"),
        {"repo_id": "r1", "fingerprint": "d"},
    ]
    found = [_found(f) for f in "abcd"]
    assert apply_decisions(found, await load_decisions(db, "r1")) == 1
    assert [f.get("triage_status") for f in found] == [None, "false_positive", None, None]
    assert review_reason(found[1]) == "not an issue: constant input"
    assert review_reason(found[0]) is None


def test_confirmed_outranks_every_heuristic_and_resolved_is_not_carried():
    found = [_found("a", review_hint="name match"), _found("b")]
    apply_decisions(found, [_row("a", triage_status="confirmed"), _row("b", triage_status="resolved")])
    assert review_reason(found[0]) is None
    assert "triage_status" not in found[1]


def test_rule_that_is_nearly_always_wrong_is_demoted():
    decisions = [_row(str(n)) for n in range(4)]
    fresh = _found("new")
    apply_decisions([fresh], decisions)
    assert "review_hint" not in fresh  # four decisions prove nothing yet
    decisions += [_row("4"), _row("5", triage_status="confirmed")]
    apply_decisions([fresh], decisions)
    assert fresh["review_hint"] == "this rule was wrong 5 of 6 times in this repository"
    assert rule_accuracy(decisions)[0]["false_positive_rate"] == 0.833


@pytest.mark.parametrize(
    "extra",
    [
        {"rule_id": None, "category": "injection"},  # a topic, not a rule
        {"category": "vulnerable-dependency", "package": "x"},
        {"cwe": "CWE-798"},
        {"kev": True},
        {"reachable": True},
        {"dataflow": {"status": "confirmed"}},
    ],
)
def test_a_noisy_rule_says_nothing_about_proven_findings_packages_and_secrets(extra):
    key = {k: extra[k] for k in ("rule_id", "category") if k in extra}
    fresh = _found("new", **extra)
    apply_decisions([fresh], [_row(str(n), **key) for n in range(9)])
    assert "review_hint" not in fresh
