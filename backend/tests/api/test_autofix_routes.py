"""POST /api/autofix returns the diff with its verification record, and keeps the record."""

from __future__ import annotations

import shutil
from unittest.mock import AsyncMock, MagicMock

import pytest

from api import deps
from api.routes import autofix
from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures

pytestmark = pytest.mark.skipif(shutil.which("bandit") is None, reason="needs bandit")

DIFF = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-eval(input())\n+int(input())\n"


@pytest.fixture
def llm(client):
    fake = MagicMock()
    fake.generate_completion = AsyncMock(return_value=DIFF)
    fake.default_provider = AsyncMock(return_value="anthropic")
    client.app.dependency_overrides[deps.get_llm_orchestrator] = lambda: fake
    yield fake
    client.app.dependency_overrides.clear()


def test_the_response_and_the_finding_carry_the_record(client, db, llm, tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "a.py").write_text("eval(input())\n")
    monkeypatch.setattr(autofix, "clone_repository", AsyncMock(return_value=str(checkout)))
    monkeypatch.setattr(autofix, "clone_token", AsyncMock(return_value=None))
    db.vulnerabilities.docs[0].update(detected_by="Bandit", category="bandit-B307", severity="medium")
    headers = issue(db, "acme", UserRole.SECURITY_LEAD)
    body = client.post("/api/autofix", json={"vulnerability_id": "vuln-1"}, headers=headers).json()
    assert body["diff"].startswith("--- a/a.py")
    assert body["verification"]["verified"] is True, body
    assert db.vulnerabilities.docs[0]["fix_verification"] == body["verification"]
    assert db.vulnerabilities.docs[0].get("triage_status") is None, "verifying a proposal closes nothing"


def test_written_advice_is_reported_as_not_checked(client, db, llm, monkeypatch):
    llm.generate_vulnerability_fix = AsyncMock(return_value="Do not use eval.")
    llm.get_default_model = MagicMock(return_value="m")
    monkeypatch.setattr(deps.state, "llm_orchestrator", llm)
    monkeypatch.setattr(deps.state, "settings_manager", MagicMock())
    headers = issue(db, "acme", UserRole.SECURITY_LEAD)
    response = client.post("/api/ai/fix-recommendation", json={"vulnerability_id": "vuln-1"}, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["verification"]["status"] == "not_checked"
    assert response.json()["verification"]["verified"] is False
