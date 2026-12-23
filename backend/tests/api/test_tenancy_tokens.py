"""Token, tenant and runner lifecycle, audit identity, and the tenancy migration."""

from __future__ import annotations

import asyncio

import pytest

from api import deps
from auth.models import UserRole
from tests.api.memdb import MemDB
from tests.api.tenancy_support import ADMIN_ENV, tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.api.tenancy_support import issue as _issue


def test_token_lifecycle_shows_the_secret_once_and_stores_only_a_hash(client, db):
    admin = _issue(db, "acme", UserRole.ADMIN)
    made = client.post(
        "/api/tokens", headers=admin, json={"name": "ci", "role": "developer", "repo_ids": ["repo-1"]}
    )
    assert made.status_code == 201
    secret = made.json()["token"]
    assert all(secret not in str(d) for d in db.api_tokens.docs)
    listed = client.get("/api/tokens", headers=admin)
    assert secret not in listed.text and "token_hash" not in listed.text
    caller = {"Authorization": f"Bearer {secret}"}
    me = client.get("/api/auth/me", headers=caller).json()
    assert (me["tenant_id"], me["role"], me["repo_ids"]) == ("acme", "developer", ["repo-1"])
    assert "scan:start" in me["permissions"] and "token:manage" not in me["permissions"]
    assert client.post(f"/api/tokens/{made.json()['id']}/revoke", headers=admin).status_code == 200
    assert client.get("/api/auth/me", headers=caller).status_code == 401


def test_expired_and_foreign_tokens(client, db):
    headers = _issue(db, "acme", UserRole.ADMIN)
    db.api_tokens.docs[-1]["expires_at"] = "2020-01-01T00:00:00+00:00"
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    victim = _issue(db, "globex", UserRole.ADMIN)
    attacker = _issue(db, "acme", UserRole.ADMIN)
    victim_id = db.api_tokens.docs[-2]["_id"]
    assert client.post(f"/api/tokens/{victim_id}/revoke", headers=attacker).status_code == 404
    assert client.get("/api/auth/me", headers=victim).status_code == 200


def test_deactivated_tenant_is_locked_out(client, db):
    headers = _issue(db, "acme", UserRole.ADMIN)
    operator = {"Authorization": f"Bearer {ADMIN_ENV}"}
    assert client.patch("/api/tenants/acme", headers=operator, json={"active": False}).status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 403


def test_only_the_operator_tenant_manages_tenants(client, db):
    assert client.get("/api/tenants", headers=_issue(db, "acme", UserRole.ADMIN)).status_code == 403
    assert client.get("/api/tenants", headers={"Authorization": f"Bearer {ADMIN_ENV}"}).status_code == 200


def test_scopes_narrow_a_role(client, db):
    reader = _issue(db, "acme", UserRole.ADMIN, scopes=["read"])
    assert client.get("/api/repositories", headers=reader).status_code == 200
    assert client.delete("/api/repositories/repo-1", headers=reader).status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        {"name": "a", "role": "admin", "kind": "mcp"},
        {"name": "a", "role": "developer"},  # restricted role without repositories
        {"name": "a", "role": "admin", "scopes": ["nope"]},
        {"name": "a", "role": "admin", "tenant_id": "globex"},  # unknown field
    ],
)
def test_unsafe_token_requests_are_rejected(client, db, body):
    assert (
        client.post("/api/tokens", headers=_issue(db, "acme", UserRole.ADMIN), json=body).status_code == 422
    )


def test_runner_enrollment_secret_binds_the_runner_to_its_tenant(client, db):
    secret = _issue(db, "acme", UserRole.AUDITOR, kind="runner")["Authorization"].removeprefix("Bearer ")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {secret}"}).status_code == 401
    body = {"runner_name": "r", "enrollment_token": secret}
    runner = client.post("/api/runners/enroll", json=body)
    assert runner.status_code == 200 and db.runners.docs[0]["tenant_id"] == "acme"
    db.scan_jobs.docs.append(
        {"id": "job-g", "tenant_id": "globex", "scan_id": "scan-3", "repo_id": "repo-3", "status": "queued",
         "network_zone": "internal", "required_scanners": [], "required_capabilities": [], "created_at": "1"}
    )  # fmt: skip
    claim = client.post("/api/runners/jobs/claim", json={},
                        headers={"Authorization": f"Bearer {runner.json()['runner_token']}"})  # fmt: skip
    assert claim.json()["job"] is None


def test_audit_events_carry_the_real_tenant_and_actor(client, db):
    admin = _issue(db, "acme", UserRole.ADMIN)
    token_id = db.api_tokens.docs[-1]["_id"]
    client.post("/api/tokens", headers=admin, json={"name": "ci", "role": "auditor", "repo_ids": ["repo-1"]})
    event = db.audit_log.docs[-1]
    assert (event["action"], event["tenant_id"], event["actor_id"]) == ("token.created", "acme", token_id)


def test_a_route_without_authentication_cannot_reach_tenant_data(db):
    from starlette.requests import Request

    with pytest.raises(RuntimeError, match="authenticated caller"):
        deps.get_db(Request({"type": "http", "headers": [], "state": {}}))


def test_migration_is_idempotent():
    from services import tenancy

    class Indexed(MemDB):
        pass

    mem = Indexed()
    mem.scans.docs += [{"id": "old"}, {"id": "new", "tenant_id": "acme"}]
    calls = []

    async def no_indexes(db):
        calls.append(1)

    original, tenancy.ensure_indexes = tenancy.ensure_indexes, no_indexes
    try:
        assert asyncio.run(tenancy.migrate(mem)) == {"scans": 1}
        assert asyncio.run(tenancy.migrate(mem)) == {}
    finally:
        tenancy.ensure_indexes = original
    assert [d["tenant_id"] for d in mem.scans.docs] == ["default", "acme"]
    assert len(mem.tenants.docs) == 1


def test_autofix_uses_its_own_checkout_and_no_caller_path(client, db, monkeypatch, tmp_path):
    from api.routes import autofix

    seen = {}
    checkout = tmp_path / "co"
    checkout.mkdir()

    async def clone(url, token, branch, name):
        seen["clone"] = (token, name)
        return str(checkout)

    async def fix(finding, *, repo_path, provider, **_):
        seen["repo_path"], seen["provider"] = repo_path, provider
        raise RuntimeError("stop here")

    class Orchestrator:
        async def default_provider(self):
            return "custom"

    monkeypatch.setattr(deps.state, "llm_orchestrator", Orchestrator())
    monkeypatch.setattr(autofix, "clone_repository", clone)
    monkeypatch.setattr(autofix, "generate_autofix", fix)
    admin = _issue(db, "acme", UserRole.ADMIN)
    body = {"vulnerability_id": "vuln-1", "repo_path": "/etc"}
    assert client.post("/api/autofix", headers=admin, json=body).status_code == 422
    assert client.post("/api/autofix", headers=admin, json={"vulnerability_id": "vuln-3"}).status_code == 404
    client.post("/api/autofix", headers=admin, json={"vulnerability_id": "vuln-1"})
    assert seen["repo_path"] == str(checkout) and seen["clone"][0] == "git-secret-1"
    assert seen["provider"] == "custom"  # the configured one, as the caller named none
    assert not checkout.exists()  # removed even though the fix failed


def _run_queued(db):
    from services import scan_jobs, scan_queue

    async def run():
        while scan := await scan_queue.claim(db, "test:1"):
            await scan_jobs.run_job(db, scan)

    asyncio.run(run())


def test_queued_scans_run_as_the_callers_tenant(client, db, monkeypatch):
    """Settings and provider keys follow the tenant that asked for the scan."""
    from auth.principal import current_tenant
    from services import scan_jobs

    seen = []

    async def clone(*_):
        return "/nonexistent"

    async def commit(_path):
        return "c" * 40

    async def scan(scoped, repo_id, scan_id, path, **_):
        await scoped.scans.update_one({"id": scan_id}, {"$set": {"status": "completed"}})
        seen.append((current_tenant(), await scoped.repositories.find_one({"id": "repo-3"})))

    monkeypatch.setattr(scan_jobs, "clone_repository", clone)
    monkeypatch.setattr(scan_jobs, "head_commit", commit)
    monkeypatch.setattr(scan_jobs, "process_scan_with_timeout", scan)
    for tenant, repo in (("acme", "repo-1"), ("globex", "repo-3")):
        dev = _issue(db, tenant, UserRole.DEVELOPER, repos=[repo])
        assert client.post(f"/api/scans/{repo}", headers=dev).status_code == 200
        _run_queued(db)
    assert [t for t, _ in seen] == ["acme", "globex"]
    assert seen[0][1] is None  # acme's scan cannot read globex's repository


def test_scans_use_only_their_own_tenants_saved_git_token(client, db, monkeypatch):
    from services import scan_jobs
    from services.scan_pipeline import CloneError

    used = []

    async def clone(_url, token, *_):
        used.append(token)
        raise CloneError("stop here")

    monkeypatch.setattr(scan_jobs, "clone_repository", clone)
    for repo in db.repositories.docs:
        repo.update(access_token=None, added_via="git_integration")
    saved = {"provider": "github", "name": "GitHub", "is_connected": True}
    db.git_integrations.docs.append({**saved, "tenant_id": "acme", "access_token": "acme-token"})
    for tenant, repo in (("globex", "repo-3"), ("acme", "repo-1")):
        dev = _issue(db, tenant, UserRole.DEVELOPER, repos=[repo])
        assert client.post(f"/api/scans/{repo}", headers=dev).status_code == 200
        _run_queued(db)
    assert used == [None, "acme-token"]
