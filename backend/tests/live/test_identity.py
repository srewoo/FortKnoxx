"""Live findings keep their identity between scans (dast-orchestration/V13, triage-core/V7)."""

from __future__ import annotations

import pytest

from services.live_fingerprint import live_fingerprint, remember
from tests.live.support import database, scan, stored

ZAP_SQLI = {
    "title": "SQL Injection",
    "zap_plugin_id": "40018",
    "method": "GET",
    "url": "https://app.example.com/api/orders/17?q=1",
    "file_path": "/api/orders/17",
    "param": "q",
    "severity": "high",
    "category": "DAST",
    "cwe": "CWE-89",
    "detected_by": "zap_dast",
}


class _Zap:
    def __init__(self, url: str) -> None:
        self.url = url

    async def scan_target(self, *args, **kwargs):
        return [{**ZAP_SQLI, "url": self.url}]


def test_should_ignore_object_ids_and_query_values():
    other = {**ZAP_SQLI, "url": "https://app.example.com/api/orders/99?q=2", "description": "new text"}
    assert live_fingerprint(ZAP_SQLI) == live_fingerprint(other)


@pytest.mark.parametrize(
    "change",
    [
        {"method": "POST"},
        {"param": "sort"},
        {"url": "https://app.example.com/api/users/17"},
        {"zap_plugin_id": "40012", "title": "Cross Site Scripting"},
    ],
)
def test_should_tell_different_findings_apart(change):
    assert live_fingerprint(ZAP_SQLI) != live_fingerprint({**ZAP_SQLI, **change})


def test_should_not_merge_a_literal_path_into_a_known_route():
    def templatize(path: str) -> str:
        return "/api/users/{name}"

    admin = {"title": "t", "url": "/api/users/admin"}
    search = {"title": "t", "url": "/api/users/search"}
    assert live_fingerprint(admin, templatize) != live_fingerprint(search, templatize)
    assert live_fingerprint({"title": "t", "url": "/api/users/u81x"}, templatize) == live_fingerprint(
        {"title": "t", "url": "/api/users/u92k"}, templatize
    )


def test_should_keep_two_missing_headers_apart():
    base = {"category": "security-headers", "url": "https://app.example.com/"}
    assert live_fingerprint({**base, "title": "Missing A"}) != live_fingerprint(
        {**base, "title": "Missing B"}
    )


@pytest.mark.asyncio
async def test_should_carry_a_dismissal_to_the_next_scan():
    db = database()
    await scan(db, zap_scanner=_Zap("https://app.example.com/api/orders/17?q=1"))
    first = next(f for f in db.vulnerabilities.docs if f["detected_by"] == "zap_dast")
    first.update(triage_status="false_positive", triage_reason="test data", triage_updated_at="2026-12-01")
    db.scans.docs.insert(0, {"id": "s2", "repo_id": "r1", "status": "queued"})
    before = len(db.vulnerabilities.docs)
    db.scans.docs[0]["id"], db.scans.docs[1]["id"] = "s1", "s0"
    for finding in db.vulnerabilities.docs:
        finding["scan_id"] = "s0"  # the first scan's own findings, not a second attempt's

    await scan(db, zap_scanner=_Zap("https://app.example.com/api/orders/42?q=9"))

    again = next(f for f in db.vulnerabilities.docs[before:] if f["detected_by"] == "zap_dast")
    assert again["fingerprint"] == first["fingerprint"]
    assert again["triage_status"] == "false_positive" and again["triage_reason"] == "test data"
    assert stored(db)["status"] == "completed"
    headers = [f for f in db.vulnerabilities.docs[before:] if f["detected_by"] == "HeaderProbe"]
    assert headers and not any("triage_status" in f for f in headers)


@pytest.mark.asyncio
async def test_should_identify_agent_pentest_findings_too():
    from services.pentest_report import store_findings

    db = database()
    lead = {
        "title": "Possible IDOR",
        "severity": "info",
        "url": "/api/orders/{id}",
        "file_path": "/api/orders/{id}",
    }
    first = await store_findings(db, [dict(lead)], repo_id="r1", scan_id="a1")
    db.vulnerabilities.docs[0].update(triage_status="false_positive", triage_updated_at="2026-12-01")

    second = await store_findings(db, [dict(lead)], repo_id="r1", scan_id="a2")

    assert second[0]["fingerprint"] == first[0]["fingerprint"]
    assert second[0]["triage_status"] == "false_positive"


PROOF = {"title": "T", "test_id": "FK-MA002", "rule_id": "FK-MA002", "method": "POST", "url": "/api/users"}


def _decided(finding: dict, status: str) -> list[dict]:
    return [
        {
            "fingerprint": finding["fingerprint"],
            "triage_status": status,
            "triage_reason": "the lead was noise",
            "triage_updated_at": "2026-12-01",
        }
    ]


@pytest.mark.parametrize("status", ["false_positive", "accepted_risk"])
def test_should_not_dismiss_a_proven_flaw_with_a_decision_about_a_lead(status):
    lead = {**PROOF, "proof_outcome": "informational"}
    remember([lead], [])
    proven = {**PROOF, "proof_outcome": "confirmed", "severity": "critical"}

    remember([proven], _decided(lead, status))

    assert "triage_status" not in proven
    assert "dismissed" in proven["review_hint"]


def test_should_carry_a_decision_about_a_proven_flaw_to_the_same_proof():
    first = {**PROOF, "proof_outcome": "confirmed"}
    remember([first], [])
    again = {**PROOF, "proof_outcome": "confirmed"}

    remember([again], _decided(first, "false_positive"))

    assert again["triage_status"] == "false_positive"


@pytest.mark.parametrize(
    "seen_later",
    [{"proof_outcome": "likely"}, {"proof_outcome": None, "runtime_verified": True}],
    ids=["likely", "observed"],
)
def test_should_not_carry_a_dismissed_lead_onto_stronger_evidence(seen_later):
    base = {
        "title": "T",
        "test_id": "FK-MA002",
        "method": "POST",
        "file_path": "/api/users",
        "category": "DAST",
    }
    lead = {**base, "proof_outcome": "informational"}
    remember([lead], [])
    dismissal = {
        "fingerprint": lead["fingerprint"],
        "triage_status": "false_positive",
        "triage_updated_at": "2026-12-01",
    }
    later = {**base, **seen_later}

    remember([later], [dismissal])

    assert "triage_status" not in later
    assert "dismissed earlier" in later["review_hint"]
