"""Deduplication merges reports of one flaw, never two flaws, and records what it merged."""

from __future__ import annotations

import pytest

from engines.triage import deduplicate
from engines.triage.identity import set_identities
from engines.triage.merge import merge_same_line
from services.scan_verdict import verdict
from tests.triage_support import database, offline, run_refine, sqli  # noqa: F401 - fixture
from utils.false_positive_filter import filter_false_positives

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize(
    "second",
    [
        sqli(13),
        sqli(10, severity="critical"),
        sqli(11, code_snippet="other"),
        sqli(11, title="another sink", description="second argument"),
        sqli(11, category="python.other-rule"),
    ],
)
def test_two_flaws_are_never_merged(second):
    assert len(filter_false_positives([sqli(11), second])) == 2


def test_an_exact_repeat_is_merged_and_recorded():
    dropped: list[dict] = []
    [kept] = filter_false_positives([sqli(11), sqli(11, id="again")], dropped=dropped)
    assert [(m["detected_by"], m["line_start"]) for m in kept["merged_reports"]] == [("Semgrep", 11)]
    assert [(d["suppressed_stage"], d["merged_into"]) for d in dropped] == [("deduplication", kept["id"])]


def test_merging_two_tools_on_one_line_records_the_folded_report():
    other = sqli(11, id="b", detected_by="Bandit", title="bandit says")
    dropped: list[dict] = []
    [kept] = merge_same_line([sqli(11), other], dropped)
    assert [(m["detected_by"], m["title"]) for m in kept["merged_reports"]] == [("Bandit", "bandit says")]
    assert [(d["id"], d["merged_into"]) for d in dropped] == [("b", kept["id"])]


def test_fingerprint_dedup_keeps_two_flaws_of_one_tool():
    pair = [sqli(11, code="q", rule_id="r"), sqli(12, code="q", rule_id="r")]
    assert len(deduplicate(pair)) == 2


@pytest.mark.asyncio
async def test_dismissing_one_flaw_does_not_hide_the_one_beside_it(tmp_path):
    db = database()
    first = await run_refine(tmp_path, [sqli(11), sqli(13)], db)
    assert [f["line_start"] for f in first.vulnerabilities] == [11, 13]
    await db.vulnerabilities.insert_one(
        {
            **first.vulnerabilities[0],
            "scan_id": "old",
            "triage_status": "false_positive",
            "triage_reason": "not exploitable here",
            "triage_updated_at": "2026-01-01",
        }
    )
    second = await run_refine(tmp_path, [sqli(11), sqli(13)], db)
    db.vulnerabilities.docs = [*second.vulnerabilities, *second.review_findings]
    result = await verdict(db, {"id": "s", "status": "completed"})
    assert [b["line_start"] for b in result["breaches"]] == [13]
    assert result["exempted_count"] == 1


def _identities(root, findings):
    set_identities(findings, str(root))
    return [f["fingerprint"] for f in findings]


def test_a_decision_identity_never_covers_two_findings(tmp_path):
    block = "def f(x):\n    a = 1\n    b = 2\n    run(x)\n    c = 3\n    d = 4\n\n\n"
    (tmp_path / "app.py").write_text(block + block.replace("def f", "def g"))
    [alone] = _identities(tmp_path, [sqli(4)])
    twins = _identities(tmp_path, [sqli(4), sqli(12)])
    assert len(set(twins)) == 2 and twins[0] == alone  # f() is the same flaw with or without g()
    same_line = _identities(tmp_path, [sqli(4), sqli(4, category="python.other-rule")])
    assert len(set(same_line)) == 2
    assert _identities(tmp_path, [sqli(12), sqli(4)]) == twins[::-1]
