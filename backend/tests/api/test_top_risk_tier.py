"""The risk ranking lists confirmed findings only; review leads are not part of the verdict."""

from __future__ import annotations

from fastapi.testclient import TestClient

from auth.models import UserRole
from tests.api.tenancy_support import ADMIN_ENV, issue, tenancy_client, tenancy_db  # noqa: F401


def test_top_risk_lists_only_confirmed_findings(client: TestClient, db):
    lead = {**db.vulnerabilities.docs[0], "id": "lead", "triage_tier": "needs_review", "risk_score": 99}
    db.vulnerabilities.docs.append(lead)
    headers = issue(db, "acme", UserRole.ADMIN)
    found = client.get("/api/trends/top-risk?repo_id=repo-1", headers=headers)
    assert found.status_code == 200
    assert [f["id"] for f in found.json()] == ["vuln-1"]
