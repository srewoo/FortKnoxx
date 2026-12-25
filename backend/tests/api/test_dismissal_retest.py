"""A passing proof retest is not a second person: it asks, like any other "resolved" (ADR-020)."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from cryptography.fernet import Fernet

from api.routes import retest as retest_routes
from engines.api_testing import identity_store
from engines.api_testing.credential_store import FernetCipher
from tests.api.dismissal_support import agent, developer, gate, lead, review
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.api_testing.test_retest import BASE, TOKENS, App, _confirm, read_proof


@pytest.fixture
def fixed_app(db, monkeypatch):
    """repo-1 holds one high proof-confirmed finding (vuln-1) on an application that is now fixed."""
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    app = App("bola_read")  # an application on which a login can be shown to work
    finding = asyncio.run(_confirm(app, read_proof))
    app.flaws.discard("bola_read")
    monkeypatch.setattr(retest_routes, "repo_client_factory",
                        lambda _repo: httpx.AsyncClient(transport=httpx.MockTransport(app)))  # fmt: skip
    db.repositories.docs[0].update(target_url=BASE, target_environment="staging")
    for name, header in TOKENS.items():
        asyncio.run(identity_store.create_identity(
            db, "repo-1", name=name, role="user", user_id=None, cipher=FernetCipher(),
            recipe={"kind": "static_header", "header_name": "Authorization", "value": header}))  # fmt: skip
    for row in db.api_identities.docs:
        row["tenant_id"] = "acme"
    db.vulnerabilities.docs[0].update(finding, severity="high", triage_status="open")
    return app


def _retest(client, headers):
    response = client.post(
        "/api/repositories/repo-1/retest", headers=headers, json={"finding_ids": ["vuln-1"]}
    )
    assert response.status_code == 200, response.text
    return response.json()["results"][0]


@pytest.mark.parametrize("who", [developer, agent])
def test_a_passing_retest_of_a_blocking_finding_waits_for_a_second_person(client, db, fixed_app, who):
    token = who(db)
    result = _retest(client, token)
    assert (result["outcome"], result["dismissal_pending"]) == ("fixed", True)
    assert "reviewer" in result["reason"]
    record = db.vulnerabilities.docs[0]["dismissal"]
    assert (record["state"], record["status"], record["previous_status"]) == (
        "pending",
        "resolved",
        "confirmed",
    )
    verdict = gate(client, token)
    assert (verdict["passed"], verdict["breaches"][0]["dismissal_pending"]) == (False, True)
    assert any(e.get("dismissal") == "requested" for e in db.finding_triage_events.docs)
    assert any(a["action"] == "finding.dismissal_requested" for a in db.audit_log.docs)
    assert review(client, lead(db), record["id"], "approve").status_code == 200
    assert gate(client, token)["passed"] is True


def test_a_leads_passing_retest_closes_the_finding(client, db, fixed_app):
    token = lead(db)
    assert _retest(client, token)["dismissal_pending"] is False
    assert db.vulnerabilities.docs[0]["dismissal"]["state"] == "approved"
    assert gate(client, token)["passed"] is True


def test_a_passing_retest_of_a_low_finding_closes_it_at_once(client, db, fixed_app):
    db.vulnerabilities.docs[0]["severity"] = "low"
    token = developer(db)
    assert _retest(client, token)["dismissal_pending"] is False
    assert db.vulnerabilities.docs[0]["dismissal"]["state"] == "not_required"
