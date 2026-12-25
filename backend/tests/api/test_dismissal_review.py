"""triage-core/V6, workflow-outputs-ux/V6: one developer or agent token must not open the release gate."""

from __future__ import annotations

import asyncio

import pytest

from auth import api_auth
from auth.models import UserRole
from auth.permissions import allowed
from auth.principal import Principal
from tests.api.dismissal_support import REASON, agent, developer, dismiss, gate, lead, review
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures


@pytest.mark.parametrize("who", [developer, agent])
def test_a_false_positive_on_a_blocking_finding_waits_for_a_second_person(client, db, who):
    token = who(db)
    body = dismiss(client, token).json()
    assert body["triage_status"] == "false_positive"
    assert body["dismissal"]["state"] == "pending"
    assert body["dismissal"]["previous_status"] == "open"
    assert body["dismissal"]["reason"] == REASON and body["dismissal"]["requested_by"]
    verdict = gate(client, token)
    assert (verdict["passed"], verdict["breach_count"], verdict["exempted_count"]) == (False, 1, 0)
    assert verdict["breaches"][0]["dismissal_pending"] is True
    # Still among the results, and still counted.
    assert [
        f["dismissal"]["state"] for f in client.get("/api/vulnerabilities/scan-1", headers=token).json()
    ] == ["pending"]


@pytest.mark.parametrize("who", [developer, agent])
def test_confirmed_then_resolved_needs_a_reason_and_a_second_person(client, db, who):
    token = who(db)
    assert dismiss(client, token, {"status": "confirmed"}).status_code == 200
    assert dismiss(client, token, {"status": "resolved"}).status_code == 422
    body = dismiss(client, token, {"status": "resolved", "reason": "Fixed in the last commit"}).json()
    assert (body["dismissal"]["state"], body["dismissal"]["previous_status"]) == ("pending", "confirmed")
    assert gate(client, token)["passed"] is False


def test_an_environment_agent_token_cannot_open_the_gate(client, db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_PAT", "unit-test-agent-token-0123456789")
    api_auth.configured_token_hashes.cache_clear()
    db.repositories.docs.append({"id": "repo-d", "tenant_id": "default"})
    db.scans.docs.append({"id": "scan-d", "tenant_id": "default", "repo_id": "repo-d", "status": "completed"})
    db.vulnerabilities.docs.append(
        {
            "id": "vuln-d",
            "tenant_id": "default",
            "repo_id": "repo-d",
            "scan_id": "scan-d",
            "severity": "critical",
        }
    )
    token = {"Authorization": "Bearer unit-test-agent-token-0123456789"}
    assert dismiss(client, token, fid="vuln-d").json()["dismissal"]["state"] == "pending"
    assert gate(client, token, "scan-d")["passed"] is False


def test_the_permission_is_for_leads_and_admins_and_never_for_agents_or_triage_scopes():
    def may(role, kind="api_token", scopes=()):
        return allowed(
            Principal(token_id="t", kind=kind, role=role, scopes=frozenset(scopes)), "vuln:dismiss_blocking"
        )

    assert may(UserRole.ADMIN) and may(UserRole.SECURITY_LEAD)
    assert not may(UserRole.DEVELOPER) and not may(UserRole.AUDITOR)
    assert not may(UserRole.ADMIN, "mcp") and not may(UserRole.SECURITY_LEAD, "mcp")
    assert not may(UserRole.ADMIN, scopes=["triage"])


def test_a_triage_scoped_admin_token_only_requests(client, db):
    token = issue(db, "acme", UserRole.ADMIN, scopes=["triage", "read"])
    assert dismiss(client, token).json()["dismissal"]["state"] == "pending"


@pytest.mark.parametrize("role", [UserRole.ADMIN, UserRole.SECURITY_LEAD])
def test_a_holder_of_the_permission_dismisses_directly(client, db, role):
    token = issue(db, "acme", role)
    assert dismiss(client, token).json()["dismissal"]["state"] == "approved"
    assert gate(client, token)["passed"] is True


def test_resolved_needs_a_reason_even_from_a_lead(client, db):
    token = lead(db)
    dismiss(client, token, {"status": "confirmed"})
    assert dismiss(client, token, {"status": "resolved"}).status_code == 422


def test_what_does_not_block_is_dismissed_at_once(client, db):
    db.vulnerabilities.docs[0]["severity"] = "low"
    token = developer(db)
    assert dismiss(client, token).json()["dismissal"]["state"] == "not_required"
    assert gate(client, token)["passed"] is True


def test_a_known_exploited_low_finding_does_block(client, db):
    db.vulnerabilities.docs[0].update(severity="low", kev=True)
    assert dismiss(client, developer(db)).json()["dismissal"]["state"] == "pending"


def test_the_scan_profile_decides_what_blocks(client, db):
    db.scans.docs[0]["profile"] = "quick"  # fails on critical only
    assert dismiss(client, developer(db)).json()["dismissal"]["state"] == "not_required"


@pytest.mark.parametrize(("mode", "state"), [("all", "pending"), ("off", None)])
def test_the_setting_chooses_the_scope(client, db, monkeypatch, mode, state):
    monkeypatch.setenv("FORTKNOXX_DISMISSAL_REVIEW", mode)
    db.vulnerabilities.docs[0]["severity"] = "low" if mode == "all" else "critical"
    record = dismiss(client, developer(db)).json().get("dismissal")
    assert (record or {}).get("state") == state


def test_a_misspelled_setting_never_opens_the_gate(client, db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_DISMISSAL_REVIEW", "of")
    token = developer(db)
    assert dismiss(client, token).status_code == 500
    assert gate(client, token)["passed"] is False


def test_the_accepted_risk_flow_is_unchanged(client, db):
    db.approvals.docs[0]["scope"]["actions"] = ["accept_risk"]
    body = {"status": "accepted_risk", "reason": "Compensating control in place", "owner": "team",
            "expires_at": "2027-06-01T00:00:00+00:00", "authorization_id": "appr-1"}  # fmt: skip
    token = lead(db)
    resp = dismiss(client, token, body)
    assert resp.status_code == 200 and resp.json().get("dismissal") is None
    assert gate(client, token)["passed"] is True


# ------------------------------------------------------------------ deciding


def _requested(client, db, who=developer):
    token = who(db)
    return token, dismiss(client, token).json()["dismissal"]["id"]


def test_approval_by_a_lead_takes_it_out_of_the_gate(client, db):
    dev, request_id = _requested(client, db)
    resp = review(client, lead(db), request_id, "approve")
    assert resp.status_code == 200, resp.text
    record = resp.json()["dismissal"]
    assert record["state"] == "approved" and record["decided_by"] != record["requested_by"]
    assert gate(client, dev)["passed"] is True
    assert client.get("/api/vulnerabilities/scan-1", headers=dev).json() == []
    assert next(s for s in db.scans.docs if s["id"] == "scan-1")["high_count"] == 0


def test_rejection_returns_it_to_where_it_was_with_the_reason(client, db):
    dev, request_id = _requested(client, db)
    reviewer = lead(db)
    assert review(client, reviewer, request_id, "reject").status_code == 422  # say why
    body = review(client, reviewer, request_id, "reject", reason="It reads the query string").json()
    assert (body["triage_status"], body["triage_reason"]) == ("open", "It reads the query string")
    assert body["dismissal"]["state"] == "rejected"
    assert gate(client, dev)["passed"] is False


@pytest.mark.parametrize("who", [developer, agent])
def test_developers_and_agents_cannot_decide(client, db, who):
    _, request_id = _requested(client, db)
    assert review(client, who(db), request_id, "approve").status_code == 403
    assert gate(client, developer(db))["passed"] is False


def test_nobody_approves_their_own_request(client, db):
    token = issue(db, "acme", UserRole.ADMIN, scopes=["triage", "read"])
    request_id = dismiss(client, token).json()["dismissal"]["id"]
    db.api_tokens.docs[-1]["scopes"] = []  # the same token, now with every permission of its role
    assert review(client, token, request_id, "approve").status_code == 403
    assert gate(client, token)["passed"] is False


def test_the_same_user_with_another_token_is_still_the_requester(client, db):
    dev = developer(db)
    db.api_tokens.docs[-1]["user_id"] = "u1"
    request_id = dismiss(client, dev).json()["dismissal"]["id"]
    other = lead(db)
    db.api_tokens.docs[-1]["user_id"] = "u1"
    assert review(client, other, request_id, "approve").status_code == 403


def test_a_request_cannot_be_repeated_or_swapped_under_the_reviewer(client, db):
    dev, request_id = _requested(client, db)
    assert dismiss(client, dev).status_code == 409
    assert review(client, lead(db), "dis_other", "approve").status_code == 409
    assert gate(client, dev)["passed"] is False
    assert dismiss(client, dev, {"status": "open"}).json()["dismissal"] is None  # withdrawn
    assert review(client, lead(db), request_id, "approve").status_code == 409


def test_pending_requests_are_listed_per_tenant_and_repository(client, db):
    _requested(client, db)
    body = client.get("/api/findings/pending-dismissals", headers=lead(db)).json()
    assert [f["id"] for f in body["data"]] == ["vuln-1"]
    assert body["meta"]["total"] == 1 and body["meta"]["mode"] == "gate_relevant"
    outsider = issue(db, "globex", UserRole.ADMIN)
    assert client.get("/api/findings/pending-dismissals", headers=outsider).json()["data"] == []
    assert review(client, outsider, "x", "approve").status_code == 404


def test_every_step_is_audited_with_actor_and_reason(client, db):
    dev, request_id = _requested(client, db)
    review(client, lead(db), request_id, "reject", reason="It reads the query string")
    actions = {a["action"]: a for a in db.audit_log.docs}
    assert actions["finding.dismissal_requested"]["diff"]["reason"] == REASON
    assert actions["finding.dismissal_rejected"]["diff"]["reason"] == "It reads the query string"
    assert (
        actions["finding.dismissal_requested"]["actor_id"]
        != actions["finding.dismissal_rejected"]["actor_id"]
    )
    history = client.get("/api/findings/vuln-1/history", headers=dev).json()
    assert [e["dismissal"] for e in history] == ["requested", "rejected"]
    assert request_id == history[0]["dismissal_id"]


def test_a_pending_dismissal_is_not_reported_as_not_affected():
    from exporters.openvex import export

    finding = {"id": "f", "category": "dependency", "package": "lodash", "installed_version": "4.0.0",
               "advisory_ids": ["CVE-2024-0001"], "cve_id": "CVE-2024-0001", "file_path": "package-lock.json",
               "detected_by": "Trivy", "triage_status": "false_positive", "triage_reason": "unused",
               "dismissal": {"state": "pending", "previous_status": "open"}}  # fmt: skip
    assert export([finding], document_id="urn:x")["statements"][0]["status"] == "under_investigation"


@pytest.mark.parametrize("who", [developer, agent])
def test_the_pull_request_check_keeps_failing_until_approval(client, db, who):
    from services.pull_requests.publish import _state

    db.scans.docs.append(
        {
            "tenant_id": "acme",
            "repo_id": "repo-1",
            "id": "pr",
            "status": "completed",
            "scan_type": "pull_request",
        }
    )
    db.pull_request_findings.docs.append(
        {
            "tenant_id": "acme",
            "repo_id": "repo-1",
            "id": "p1",
            "scan_id": "pr",
            "severity": "critical",
            "pull_request_role": "new",
            "fingerprint": "fp",
        }  # fmt: skip
    )
    token = who(db)
    assert dismiss(client, token, fid="p1").json()["dismissal"]["state"] == "pending"
    assert _state(gate(client, token, "pr")) == "failure"


def test_one_answer_settles_every_scan_that_inherited_the_request(client, db):
    dev, request_id = _requested(client, db)
    original = next(f for f in db.vulnerabilities.docs if f["id"] == "vuln-1")
    db.vulnerabilities.docs.append({**original, "id": "vuln-again", "scan_id": "scan-2"})
    reviewer = lead(db)
    assert client.get("/api/findings/pending-dismissals", headers=reviewer).json()["meta"]["total"] == 1
    assert review(client, reviewer, request_id, "approve").status_code == 200
    states = {f["id"]: f["dismissal"]["state"] for f in db.vulnerabilities.docs if f.get("dismissal")}
    assert states == {"vuln-1": "approved", "vuln-again": "approved"}


def test_a_developer_sees_only_requests_of_assigned_repositories(client, db):
    _requested(client, db)
    elsewhere = issue(db, "acme", UserRole.DEVELOPER, repos=["repo-2"])
    assert client.get("/api/findings/pending-dismissals", headers=elsewhere).json()["data"] == []
    mine = client.get("/api/findings/pending-dismissals?repo_id=repo-1", headers=elsewhere)
    assert mine.status_code == 403


def test_a_misspelled_setting_refuses_only_dismissals(client, db, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_DISMISSAL_REVIEW", "of")
    token = developer(db)
    for body in ({"status": "needs_triage"}, {"status": "confirmed"}):
        assert dismiss(client, token, body).status_code == 200, body


def test_a_misspelled_setting_stops_the_application_at_boot(monkeypatch):
    from api.lifespan import build_lifespan

    monkeypatch.setenv("FORTKNOXX_DISMISSAL_REVIEW", "of")

    async def boot() -> None:
        async with build_lifespan(None, None)(None):
            pytest.fail("started with an unreadable review setting")

    with pytest.raises(RuntimeError, match="FORTKNOXX_DISMISSAL_REVIEW"):
        asyncio.run(boot())
