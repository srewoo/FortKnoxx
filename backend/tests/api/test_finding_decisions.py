"""Deciding about a finding updates the scan at once, and an LLM can't open the release gate."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures


@pytest.fixture
def dev(db):
    return issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])


@pytest.fixture
def lead(db):
    return issue(db, "acme", UserRole.SECURITY_LEAD)


def _scan(db):
    return next(d for d in db.scans.docs if d["id"] == "scan-1")


def test_dismiss_and_undo_move_the_finding_and_recount(client, db, dev, lead):
    dismiss = {"status": "false_positive", "reason": "The input is a constant"}
    assert client.patch("/api/findings/vuln-1", headers=lead, json=dismiss).status_code == 200
    assert client.get("/api/vulnerabilities/scan-1", headers=dev).json() == []
    review = client.get("/api/vulnerabilities/scan-1/review", headers=dev).json()
    assert review[0]["review_reason"] == "not an issue: The input is a constant"
    assert (_scan(db)["high_count"], _scan(db)["review_count"], _scan(db)["security_score"]) == (0, 1, 100)

    assert client.patch("/api/findings/vuln-1", headers=dev, json={"status": "open"}).status_code == 200
    assert len(client.get("/api/vulnerabilities/scan-1", headers=dev).json()) == 1
    assert (_scan(db)["high_count"], _scan(db)["review_count"], _scan(db)["security_score"]) == (1, 0, 92)


def test_confirming_brings_a_lead_into_the_results(client, db, dev):
    db.vulnerabilities.docs[0].update(triage_tier="needs_review", review_reason="name match")
    assert client.patch("/api/findings/vuln-1", headers=dev, json={"status": "confirmed"}).status_code == 200
    assert len(client.get("/api/vulnerabilities/scan-1", headers=dev).json()) == 1


def test_gate_still_counts_what_only_the_llm_demoted(client, db, dev):
    finding = db.vulnerabilities.docs[0]
    finding.update(severity="critical", triage_tier="needs_review")
    assert client.get("/api/scans/detail/scan-1/gate", headers=dev).json()["passed"] is True
    finding["review_source"] = "llm"
    assert client.get("/api/scans/detail/scan-1/gate", headers=dev).json()["passed"] is False


def test_scanner_accuracy_is_per_repository(client, db, dev):
    for doc in db.vulnerabilities.docs:
        doc.update(fingerprint=doc["id"], triage_updated_at="2026-01-01", triage_status="false_positive")
    body = client.get("/api/repositories/repo-1/scanner-accuracy", headers=dev).json()
    assert body["meta"] == {"decisions": 1}
    assert (body["data"][0]["scanner"], body["data"][0]["false_positive_rate"]) == ("x", 1.0)
    assert client.get("/api/repositories/repo-3/scanner-accuracy", headers=dev).status_code in (403, 404)


def test_a_decision_on_a_live_scan_recounts_without_inventing_a_score(client, db, dev):
    _scan(db).update(scan_type="dast")
    assert client.patch("/api/findings/vuln-1", headers=dev, json={"status": "confirmed"}).status_code == 200
    assert _scan(db)["high_count"] == 1
    assert "security_score" not in _scan(db)
