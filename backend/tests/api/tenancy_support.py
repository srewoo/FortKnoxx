"""Two tenants, three repositories, issued tokens: shared by the tenancy tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from api import deps
from auth import api_auth
from auth.models import UserRole
from db_client.tenant_scope import TenantDatabase
from services.tenancy import build_token
from settings.git_integration import GitIntegrationService
from tests.api.memdb import MemDB

ADMIN_ENV = "unit-test-operator-token-0123456789"


def issue(db: MemDB, tenant: str, role: UserRole, *, repos=(), kind="api_token", scopes=()) -> dict[str, str]:
    secret, doc = build_token(tenant_id=tenant, name="t", role=role, kind=kind, repo_ids=list(repos),
                              scopes=list(scopes), ttl_days=1, created_by="test")  # fmt: skip
    db.api_tokens.docs.append(doc)
    return {"Authorization": f"Bearer {secret}"}


@pytest.fixture(name="db")
def tenancy_db(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", ADMIN_ENV)
    for name in ("FORTKNOXX_AUTH_DISABLED", "FORTKNOXX_PAT", "FORTKNOXX_APPROVER_TOKEN_IDS"):
        monkeypatch.delenv(name, raising=False)
    api_auth.configured_token_hashes.cache_clear()
    mem = MemDB()
    mem.tenants.docs += [{"_id": t, "active": True} for t in ("default", "acme", "globex")]
    for tenant, n in (("acme", 1), ("acme", 2), ("globex", 3)):
        repo = {"id": f"repo-{n}", "tenant_id": tenant, "name": f"r{n}", "url": "https://github.com/a/b",
                "access_token": f"git-secret-{n}", "created_at": "2026-12-01T00:00:00+00:00"}  # fmt: skip
        mem.repositories.docs.append(repo)
        common = {"tenant_id": tenant, "repo_id": repo["id"]}
        mem.scans.docs.append(
            {**common, "id": f"scan-{n}", "status": "completed", "started_at": "2026-12-01T00:00:00+00:00"}
        )
        mem.vulnerabilities.docs.append(
            {**common, "id": f"vuln-{n}", "scan_id": f"scan-{n}", "severity": "high", "title": f"secret-title-{n}",
             "description": "d", "file_path": "a.py", "line_start": 1, "line_end": 1, "category": "c",
             "owasp_category": "A01", "code_snippet": "", "detected_by": "x", "created_at": "2026-12-01T00:00:00+00:00"}
        )  # fmt: skip
        mem.approvals.docs.append(
            {"id": f"appr-{n}", "tenant_id": tenant, "scope": {"repo_id": repo["id"], "environment": "production", "actions": ["dast"]},
             "expires_at": "2099-01-01T00:00:00+00:00", "revoked_at": None}
        )  # fmt: skip
    monkeypatch.setattr(deps.state, "db", mem)
    monkeypatch.setattr(deps.state, "git_integration_service", GitIntegrationService(TenantDatabase(mem)))
    yield mem
    api_auth.configured_token_hashes.cache_clear()


@pytest.fixture(name="client")
def tenancy_client(db):
    import server

    return TestClient(server.app, raise_server_exceptions=False)
