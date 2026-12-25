"""Finding rows the triage and dismissal routes return carry no storage-only fields."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures

_INTERNAL = {"tenant_id", "_id"}


@pytest.fixture
def lead(db):
    return issue(db, "acme", UserRole.SECURITY_LEAD)


@pytest.fixture
def dev(db):
    return issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])


def _leaks(row: dict) -> set[str]:
    return _INTERNAL & set(row)


def test_should_not_return_storage_fields_when_a_finding_is_decided(client, db, lead):
    assert db.vulnerabilities.docs[0].get("tenant_id"), "the fixture stores a tenant on the row"
    body = client.patch("/api/findings/vuln-1", headers=lead, json={"status": "confirmed"}).json()
    assert body["id"] == "vuln-1"
    assert not _leaks(body)


def test_should_not_return_storage_fields_when_findings_are_searched(client, lead):
    rows = client.get("/api/findings?repo_id=repo-1", headers=lead).json()["data"]
    assert rows and not any(_leaks(row) for row in rows)


def test_should_not_return_storage_fields_in_a_finding_history(client, lead):
    client.patch("/api/findings/vuln-1", headers=lead, json={"status": "confirmed"})
    events = client.get("/api/findings/vuln-1/history", headers=lead).json()
    assert events and not any(_leaks(event) for event in events)


def test_should_not_return_storage_fields_for_a_waiting_dismissal(client, db, dev, lead, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_DISMISSAL_REVIEW", "all")
    db.vulnerabilities.docs[0].update(severity="critical")
    asked = client.patch(
        "/api/findings/vuln-1",
        headers=dev,
        json={"status": "false_positive", "reason": "The input is a constant"},
    )
    assert asked.status_code == 200 and not _leaks(asked.json())
    waiting = client.get("/api/findings/pending-dismissals", headers=lead).json()["data"]
    assert waiting
    assert not any(_leaks(row) for row in waiting)
    decided = client.post(
        "/api/findings/vuln-1/dismissal-review",
        headers=lead,
        json={
            "request_id": waiting[0]["dismissal"]["id"],
            "decision": "reject",
            "reason": "It is reachable from the API",
        },
    )
    assert decided.status_code == 200 and not _leaks(decided.json())


def test_should_not_return_storage_fields_for_quality_and_compliance_issues(client, db, lead):
    for name in ("quality_issues", "compliance_issues"):
        getattr(db, name).docs.append(
            {"id": f"{name}-1", "tenant_id": "acme", "scan_id": "scan-1", "repo_id": "repo-1"}
        )
    for path in (
        "/api/quality/scan-1",
        "/api/quality/repo/repo-1",
        "/api/compliance/scan-1",
        "/api/compliance/repo/repo-1",
    ):
        rows = client.get(path, headers=lead).json()
        assert rows and not any(_leaks(row) for row in rows), path
