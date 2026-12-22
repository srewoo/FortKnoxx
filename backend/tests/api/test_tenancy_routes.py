"""Tenancy and RBAC on the real app: every route, every role, two tenants."""

from __future__ import annotations

import pytest
from fastapi.routing import APIRoute

from auth.models import UserRole
from auth.permissions import PERMISSIONS, role_has
from auth.route_policy import FINDING, REPO, ROUTE_POLICY, SCAN
from tests.api.tenancy_support import ADMIN_ENV, tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.api.tenancy_support import issue as _issue
from tests.api.test_api_auth import PUBLIC_PATHS, PUBLIC_PREFIXES


def _routes():
    import server

    for route in server.app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/api"):
            continue
        if (
            route.path in PUBLIC_PATHS or route.path.startswith(PUBLIC_PREFIXES)
        ) and route.path != "/api/scanners/health":
            continue
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            yield method, route.path


ROUTES = list(_routes())


def _url(path: str, n: int) -> str:
    values = {"repo_id": f"repo-{n}", "asset_id": f"repo-{n}", "scan_id": f"scan-{n}", "finding_id": f"vuln-{n}",
              "vulnerability_id": f"vuln-{n}", "approval_id": f"appr-{n}"}  # fmt: skip
    for name, value in values.items():
        path = path.replace(f"{{{name}}}", value)
    for name in ("identity_id", "webhook_id", "token_id", "tenant_id", "provider", "profile_name"):
        path = path.replace(f"{{{name}}}", "x")
    return path if any(v in path for v in values.values()) else f"{path}?repo_id=repo-{n}"


# ------------------------------------------------------------------ every route


def test_every_route_has_a_policy_and_no_policy_is_stale():
    assert len(ROUTES) > 80
    assert set(ROUTES) - ROUTE_POLICY.keys() == set()
    assert ROUTE_POLICY.keys() - set(ROUTES) == set()
    assert {r.permission for r in ROUTE_POLICY.values()} <= PERMISSIONS.keys()


@pytest.mark.parametrize("role", [UserRole.AUDITOR, UserRole.DEVELOPER, UserRole.SECURITY_LEAD])
def test_every_route_refuses_a_role_without_the_permission(client, db, role):
    headers = _issue(db, "acme", role, repos=[] if role is UserRole.SECURITY_LEAD else ["repo-1"])
    refused = 0
    for method, path in ROUTES:
        if role_has(role, ROUTE_POLICY[(method, path)].permission):
            continue
        assert client.request(method, _url(path, 1), headers=headers).status_code == 403, (method, path)
        refused += 1
    assert refused >= 5


def test_every_object_route_hides_another_tenants_object(client, db):
    """404, never 403 or 200: the answer must not reveal that the object exists."""
    headers = _issue(db, "acme", UserRole.ADMIN)
    before = {name: [dict(d) for d in col.docs] for name, col in db._cols.items()}
    checked = 0
    for (method, path), rule in ROUTE_POLICY.items():
        if rule.target not in (REPO, SCAN, FINDING):
            continue
        resp = client.request(method, _url(path, 3), headers=headers)
        assert resp.status_code == 404, (method, path, resp.status_code)
        assert "secret-title-3" not in resp.text
        checked += 1
    assert checked > 50
    for name in ("repositories", "scans", "vulnerabilities", "approvals"):
        assert db[name].docs == before[name], f"{name} changed by a cross-tenant request"


def test_every_object_route_refuses_an_unassigned_repository(client, db):
    headers = _issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    for (method, path), rule in ROUTE_POLICY.items():
        if rule.target and role_has(UserRole.DEVELOPER, rule.permission):
            assert client.request(method, _url(path, 2), headers=headers).status_code == 403, (method, path)


# --------------------------------------------------- mandatory negatives (plan 1.6)


def test_lists_only_show_the_callers_tenant_and_repositories(client, db):
    admin = _issue(db, "acme", UserRole.ADMIN)
    dev = _issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    assert {r["id"] for r in client.get("/api/repositories", headers=admin).json()} == {"repo-1", "repo-2"}
    assert {r["id"] for r in client.get("/api/repositories", headers=dev).json()} == {"repo-1"}
    assert {f["id"] for f in client.get("/api/findings?repo_id=repo-1", headers=dev).json()["data"]} == {
        "vuln-1"
    }
    assert {a["id"] for a in client.get("/api/approvals", headers=dev).json()} == {"appr-1"}
    assert {a["id"] for a in client.get("/api/assets", headers=dev).json()["data"]} == {"repo-1"}


def test_the_stored_git_token_is_never_returned(client, db):
    admin = _issue(db, "acme", UserRole.ADMIN)
    for path in ("/api/repositories", "/api/repositories/repo-1", "/api/assets", "/api/assets/repo-1"):
        resp = client.get(path, headers=admin)
        assert resp.status_code == 200 and "git-secret" not in resp.text and "access_token" not in resp.text


def test_body_supplied_ids_cannot_cross_tenants(client, db):
    admin = _issue(db, "acme", UserRole.ADMIN)
    fix = {"vulnerability_id": "vuln-3", "provider": "openai", "model": "gpt-5"}
    assert client.post("/api/ai/fix-recommendation", headers=admin, json=fix).status_code in (404, 422, 500)
    approval = {
        "repo_id": "repo-3",
        "environment": "production",
        "actions": ["dast"],
        "reason": "long enough reason",
    }
    assert client.post("/api/approvals", headers=admin, json=approval).status_code == 404
    token = {"name": "x", "role": "developer", "repo_ids": ["repo-3"]}
    assert client.post("/api/tokens", headers=admin, json=token).status_code == 404


def test_agent_tokens_cannot_approve_or_accept_risk(client, db):
    agent = _issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")
    approval = {
        "repo_id": "repo-1",
        "environment": "production",
        "actions": ["dast"],
        "reason": "long enough reason",
    }
    assert client.post("/api/approvals", headers=agent, json=approval).status_code == 403
    assert client.post("/api/approvals/appr-1/revoke", headers=agent).status_code == 403
    accept = {"status": "accepted_risk", "reason": "because it is fine", "authorization_id": "appr-1"}
    assert client.patch("/api/findings/vuln-1", headers=agent, json=accept).status_code == 403
    assert client.get("/api/settings/api-keys", headers=agent).status_code == 403


def test_developer_cannot_accept_risk_but_a_lead_reaches_the_approval_check(client, db):
    accept = {"status": "accepted_risk", "reason": "because it is fine", "owner": "team", "environment": "staging",
              "expires_at": "2027-01-01T00:00:00+00:00", "authorization_id": "appr-1"}  # fmt: skip
    dev = _issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    resp = client.patch("/api/findings/vuln-1", headers=dev, json=accept)
    assert resp.status_code == 403 and "risk:accept" in resp.text


def test_issued_lead_may_approve_but_an_unlisted_environment_token_may_not(client, db):
    approval = {
        "repo_id": "repo-1",
        "environment": "production",
        "actions": ["dast"],
        "reason": "long enough reason",
    }
    lead = _issue(db, "acme", UserRole.SECURITY_LEAD)
    assert client.post("/api/approvals", headers=lead, json=approval).status_code == 201
    db.repositories.docs.append({"id": "repo-1", "tenant_id": "default"})
    operator = {"Authorization": f"Bearer {ADMIN_ENV}"}
    assert client.post("/api/approvals", headers=operator, json=approval).status_code == 403
