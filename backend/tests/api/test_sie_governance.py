"""Approvals, triage lifecycle, release gate, and scan profiles (SIE gap items 1, 2, 3, 5)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import approvals as approval_routes
from api.routes import policies as policy_routes
from api.routes import scans as scan_routes
from api.routes import triage as triage_routes
from auth.api_auth import Principal, require_api_auth
from auth.models import UserRole
from services.finding_triage import sweep_expired_acceptances
from tests.api.memdb import MemDB

APPROVER = "approver0001"
DEV = "developer001"


@pytest.fixture
def db() -> MemDB:
    mem = MemDB()
    mem.repositories.docs.append({"id": "repo-1", "name": "svc", "target_environment": "production"})
    mem.repositories.docs.append({"id": "repo-2", "name": "other"})
    mem.scans.docs.append({"id": "scan-1", "repo_id": "repo-1", "status": "completed"})
    mem.vulnerabilities.docs.extend(
        [
            {
                "id": "f-crit",
                "repo_id": "repo-1",
                "scan_id": "scan-1",
                "severity": "critical",
                "title": "SQLi",
                "detected_by": "semgrep",
                "created_at": datetime(2026, 12, 1, tzinfo=UTC),
            },
            {
                "id": "f-low",
                "repo_id": "repo-1",
                "scan_id": "scan-1",
                "severity": "low",
                "title": "Info leak",
                "detected_by": "bandit",
                "created_at": datetime(2026, 12, 2, tzinfo=UTC),
            },
        ]
    )
    return mem


@pytest.fixture
def as_user(db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_APPROVER_TOKEN_IDS", APPROVER)
    app = FastAPI()
    router = APIRouter(prefix="/api")
    for mod in (scan_routes, policy_routes, approval_routes, triage_routes):
        router.include_router(mod.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    app.dependency_overrides[deps.get_git_integration] = lambda: None
    client = TestClient(app)

    def _as(token_id: str) -> TestClient:
        app.dependency_overrides[require_api_auth] = lambda: Principal(token_id=token_id, kind="env_token", role=UserRole.ADMIN)
        return client

    return _as


def _approve(client, actions, repo_id="repo-1", environment="production"):
    resp = client.post(
        "/api/approvals",
        json={
            "repo_id": repo_id,
            "environment": environment,
            "actions": actions,
            "reason": "Change ticket CHG-1234 approved",
            "ttl_hours": 4,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


# ---------------------------------------------------------------- approvals


def test_should_reject_approval_creation_when_caller_is_not_an_approver(as_user):
    resp = as_user(DEV).post(
        "/api/approvals",
        json={
            "repo_id": "repo-1",
            "environment": "production",
            "actions": ["verify"],
            "reason": "trust me please",
            "ttl_hours": 1,
        },
    )
    assert resp.status_code == 403


def test_should_reject_production_verify_when_authorization_id_is_arbitrary(as_user):
    resp = as_user(DEV).post(
        "/api/scans/scan-1/verify",
        json={
            "finding_ids": ["f-crit"],
            "environment": "production",
            "authorization_id": "anything",
        },
    )
    assert resp.status_code == 403


def test_should_require_approval_when_client_claims_staging_for_a_production_target(as_user):
    resp = as_user(DEV).post("/api/scans/scan-1/verify", json={"finding_ids": ["f-crit"], "environment": "staging"})
    assert resp.status_code == 403  # registered target_environment wins


def test_should_accept_production_verify_with_matching_stored_approval(as_user):
    approval_id = _approve(as_user(APPROVER), ["verify"])
    resp = as_user(DEV).post(
        "/api/scans/scan-1/verify",
        json={
            "finding_ids": ["f-crit"],
            "environment": "production",
            "authorization_id": approval_id,
        },
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("mutation", ["wrong_action", "wrong_repo", "revoked", "expired"])
def test_should_reject_approval_that_does_not_cover_the_request(as_user, db, mutation):
    actions = ["dast"] if mutation == "wrong_action" else ["verify"]
    repo = "repo-2" if mutation == "wrong_repo" else "repo-1"
    approval_id = _approve(as_user(APPROVER), actions, repo_id=repo)
    if mutation == "revoked":
        assert as_user(APPROVER).post(f"/api/approvals/{approval_id}/revoke").json()["changed"] is True
    if mutation == "expired":
        db.approvals.docs[0]["expires_at"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    resp = as_user(DEV).post(
        "/api/scans/scan-1/verify",
        json={
            "finding_ids": ["f-crit"],
            "environment": "production",
            "authorization_id": approval_id,
        },
    )
    assert resp.status_code == 403


# ------------------------------------------------------------------ triage


def test_should_search_findings_by_severity_and_reject_unscoped_search(as_user):
    client = as_user(DEV)
    assert client.get("/api/findings").status_code == 400
    body = client.get("/api/findings", params={"repo_id": "repo-1", "severity": "critical"}).json()
    assert [f["id"] for f in body["data"]] == ["f-crit"]
    assert body["data"][0]["triage_status"] == "open"


def test_should_mark_false_positive_with_reason_and_record_history(as_user, db):
    client = as_user(DEV)
    assert client.patch("/api/findings/f-crit", json={"status": "false_positive"}).status_code == 422
    resp = client.patch(
        "/api/findings/f-crit",
        json={
            "status": "false_positive",
            "reason": "Input is a compile-time constant",
        },
    )
    assert resp.status_code == 200 and resp.json()["triage_status"] == "false_positive"
    history = client.get("/api/findings/f-crit/history").json()
    assert history[0]["from"] == "open" and history[0]["to"] == "false_positive" and history[0]["actor"] == DEV


def test_should_reject_illegal_transition(as_user):
    resp = as_user(DEV).patch("/api/findings/f-crit", json={"status": "resolved"})
    assert resp.status_code == 422  # open -> resolved skips confirmation


def test_should_require_approval_owner_and_expiry_to_accept_risk(as_user):
    expires = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    base = {
        "status": "accepted_risk",
        "reason": "Compensating WAF rule in place",
        "owner": "team-payments",
        "expires_at": expires,
    }
    client = as_user(DEV)
    assert client.patch("/api/findings/f-crit", json=base).status_code == 422  # no authorization_id
    assert client.patch("/api/findings/f-crit", json={**base, "authorization_id": "forged"}).status_code == 403
    approval_id = _approve(as_user(APPROVER), ["accept_risk"])
    resp = as_user(DEV).patch("/api/findings/f-crit", json={**base, "authorization_id": approval_id})
    assert resp.status_code == 200, resp.text
    assert resp.json()["risk_acceptance"]["approval_id"] == approval_id


def test_should_move_lapsed_acceptance_to_expiry_review(as_user, db):
    approval_id = _approve(as_user(APPROVER), ["accept_risk"])
    as_user(DEV).patch(
        "/api/findings/f-crit",
        json={
            "status": "accepted_risk",
            "reason": "Compensating WAF rule in place",
            "owner": "team-payments",
            "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
            "authorization_id": approval_id,
        },
    )
    later = datetime.now(UTC) + timedelta(days=2)
    import asyncio

    assert asyncio.run(sweep_expired_acceptances(db, now=later)) == 1
    assert db.vulnerabilities.docs[0]["triage_status"] == "expiry_review"


# ------------------------------------------------------------- gate/profile


def test_gate_should_fail_on_critical_then_pass_once_triaged(as_user):
    client = as_user(DEV)
    gate = client.get("/api/scans/detail/scan-1/gate").json()
    assert gate["passed"] is False and gate["breach_count"] == 1
    client.patch("/api/findings/f-crit", json={"status": "false_positive", "reason": "Input is a constant"})
    gate = client.get("/api/scans/detail/scan-1/gate").json()
    assert gate["passed"] is True and gate["exempted_count"] == 1


def test_gate_should_fail_partial_scan_even_with_no_findings(as_user, db):
    db.scans.docs[0].update(status="partial", status_reasons=[{"scanner": "trivy", "reason": "failed"}])
    db.vulnerabilities.docs.clear()
    gate = as_user(DEV).get("/api/scans/detail/scan-1/gate").json()
    assert gate["passed"] is False and "trivy:failed" in gate["reasons"][0]


def test_gate_should_fail_on_known_exploited_low_severity_finding(as_user, db):
    db.vulnerabilities.docs[0]["severity"] = "medium"
    db.vulnerabilities.docs[1]["kev"] = True
    gate = as_user(DEV).get("/api/scans/detail/scan-1/gate").json()
    assert gate["passed"] is False and gate["breaches"][0]["kev"] is True


def test_should_list_version_controlled_profiles(as_user):
    client = as_user(DEV)
    names = {p["name"] for p in client.get("/api/policies").json()["data"]}
    assert names == {"quick", "standard", "comprehensive"}
    assert client.get("/api/policies/profiles/quick").json()["tier"] == "fast"
    assert client.get("/api/policies/profiles/nope").status_code == 404


def test_coverage_should_report_partial_from_execution_report(as_user, db):
    db.scans.docs[0].update(
        status="partial",
        execution_report={
            "scanner_details": {
                "semgrep": {"status": "success", "findings_count": 1},
                "trivy": {"status": "failed", "error_message": "Trivy exited 2"},
            }
        },
    )
    ledger = as_user(DEV).get("/api/scans/detail/scan-1/coverage").json()
    assert ledger["scan_completeness"] == "PARTIAL"
    assert ledger["scanners_failed_or_skipped"][0]["name"] == "trivy"
