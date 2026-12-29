"""Who may open a pull request from a proposed patch, and that every attempt is recorded."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from api import deps
from api.routes import autofix
from auth.models import UserRole
from services.fix_pr import proposals
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.fix_pr.conftest import fake, remote  # noqa: F401 - fixtures
from tests.fix_pr.support import DIFF, git, point_at

URL = "/api/findings/vuln-1/pull-request"
SWITCH = "/api/repositories/repo-1/fix-pull-requests"
HASH = proposals.patch_hash(DIFF)


@pytest.fixture
def ready(db, remote, fake, monkeypatch):  # noqa: F811
    point_at(monkeypatch, remote, fake)
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "fix_pull_requests")
    db.repositories.docs[0].update(access_token="t" * 20, branch="main", fix_pull_requests={"enabled": True})
    db.vulnerabilities.docs[0].update(detected_by="Bandit", category="bandit-B307", severity="medium")
    db.fix_proposals.docs.append(
        {"tenant_id": "acme", "repo_id": "repo-1", "finding_id": "vuln-1", "patch_hash": HASH, "diff": DIFF,
         "base_commit": remote.head(), "provider": "anthropic",
         "verification": {"status": "verified", "verified": True}}
    )  # fmt: skip
    return remote, fake


def lead(db, **kw):
    return issue(db, "acme", UserRole.SECURITY_LEAD, **kw)


def post(client, headers, patch_hash=HASH, url=URL):
    return client.post(url, json={"patch_hash": patch_hash}, headers=headers)


def actions(db):
    return [row["action"] for row in db.audit_log.docs]


def test_a_person_with_the_permission_opens_it_and_it_is_audited(client, db, ready):
    response = post(client, lead(db))
    assert response.status_code == 200, response.text
    assert response.json()["url"] == "https://github.com/a/b/pull/1"
    assert actions(db) == ["fix_pr.requested", "fix_pr.opened"]
    assert "t" * 20 not in str(db.audit_log.docs)
    assert db.audit_log.docs[0]["tenant_id"] == "acme"
    state = client.get(URL, headers=lead(db)).json()
    assert state["pull_request"]["url"] == response.json()["url"]


@pytest.mark.parametrize("role", [UserRole.DEVELOPER, UserRole.AUDITOR])
def test_other_roles_may_not(client, db, ready, role):
    assert post(client, issue(db, "acme", role, repos=["repo-1"])).status_code == 403
    assert ready[1].pulls == []


@pytest.mark.parametrize("kind", ["mcp", "service"])
def test_a_machine_may_not(client, db, ready, kind):
    assert post(client, lead(db, kind=kind)).status_code in (403, 409)
    assert ready[1].pulls == []


def test_a_scoped_token_may_not(client, db, ready):
    assert post(client, lead(db, scopes=["triage", "scan"])).status_code == 403


def test_another_tenant_sees_nothing(client, db, ready):
    other = issue(db, "globex", UserRole.ADMIN)
    assert post(client, other).status_code == 404
    assert client.get(URL, headers=other).status_code == 404
    assert client.put(SWITCH, json={"enabled": True}, headers=other).status_code == 404
    assert ready[1].pulls == []


def test_off_for_the_installation(client, db, ready, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    response = post(client, lead(db))
    assert response.status_code == 409 and "installation" in response.json()["detail"]
    assert actions(db) == ["fix_pr.refused"] and ready[1].requests == []


def test_off_for_the_repository_until_a_lead_switches_it_on(client, db, ready):
    db.repositories.docs[0].pop("fix_pull_requests")
    response = post(client, lead(db))
    assert response.status_code == 409 and "repository" in response.json()["detail"]
    assert client.get(URL, headers=lead(db)).json()["available"] is False
    assert client.put(SWITCH, json={"enabled": True}, headers=lead(db)).status_code == 200
    assert "fix_pr.switched" in actions(db)
    assert client.get(SWITCH, headers=lead(db)).json()["enabled"] is True
    assert post(client, lead(db)).status_code == 200


def test_the_hash_must_be_of_a_patch_shown_for_this_finding(client, db, ready):
    assert post(client, lead(db), patch_hash="0" * 64).status_code == 409
    assert post(client, lead(db), url="/api/findings/vuln-2/pull-request").status_code == 409
    assert client.post(URL, json={"patch_hash": HASH, "diff": DIFF}, headers=lead(db)).status_code == 422
    assert ready[1].pulls == []


def test_nothing_is_written_when_it_cannot_be_audited(client, db, ready, monkeypatch):
    from api.routes import fix_pull_requests

    monkeypatch.setattr(fix_pull_requests, "record_audit", AsyncMock(return_value=False))
    assert post(client, lead(db)).status_code == 503
    assert ready[0].branches() == ["main"]


def test_a_failure_on_the_host_is_reported_and_recorded(client, db, ready):
    ready[1].refuse = (500, "boom")
    response = post(client, lead(db))
    assert response.status_code == 502 and "left on the host" in response.json()["detail"]
    assert actions(db) == ["fix_pr.requested", "fix_pr.failed"]


def test_the_autofix_answer_carries_the_hash_and_keeps_what_was_shown(client, db, tmp_path, monkeypatch):
    pytest.importorskip("bandit")
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "a.py").write_text("eval(input())\n")
    git(checkout, "init", "-q")
    git(checkout, "add", "a.py")
    git(checkout, "commit", "-q", "-m", "s")
    head = git(checkout, "rev-parse", "HEAD")
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")
    monkeypatch.setattr(autofix, "clone_repository", AsyncMock(return_value=str(checkout)))
    monkeypatch.setattr(autofix, "clone_token", AsyncMock(return_value=None))
    llm = MagicMock()
    llm.generate_completion = AsyncMock(return_value=DIFF)
    llm.default_provider = AsyncMock(return_value="anthropic")
    client.app.dependency_overrides[deps.get_llm_orchestrator] = lambda: llm
    db.vulnerabilities.docs[0].update(detected_by="Bandit", category="bandit-B307", severity="medium")
    try:
        body = client.post("/api/autofix", json={"vulnerability_id": "vuln-1"}, headers=lead(db)).json()
    finally:
        client.app.dependency_overrides.clear()
    assert body["patch_hash"] == proposals.patch_hash(body["diff"]), body
    [kept] = db.fix_proposals.docs
    assert (kept["tenant_id"], kept["repo_id"], kept["base_commit"]) == ("acme", "repo-1", head)
    assert kept["diff"] == body["diff"]
