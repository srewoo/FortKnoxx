"""The expected-access declaration over HTTP (ADR-024): who may read, edit and activate it."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures

URL = "/api/repositories/repo-1/access-policy"
OWNER_ONLY = {
    "version": 1,
    "tenancy": "single",
    "default_audience": "unspecified",
    "roles": [{"name": "user"}],
    "rules": [{"method": "GET", "path": "/api/orders/{id}", "audience": "owner"}],
}
OPEN = {**OWNER_ONLY, "rules": [{"method": "GET", "path": "/api/orders/{id}", "audience": "signed_in"}]}
REASON = "Agreed with the orders team"


@pytest.fixture(autouse=True)
def feature_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "access_policy")


def lead(db):
    return issue(db, "acme", UserRole.SECURITY_LEAD)


def developer(db):
    return issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])


def save(client, headers, document, revision=0):
    return client.put(f"{URL}/draft", headers=headers, json={"document": document, "revision": revision})


def activate(client, headers, revision=1):
    return client.post(f"{URL}/activate", headers=headers, json={"revision": revision, "reason": REASON})


def test_should_not_exist_while_the_feature_is_off(client, db, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert client.get(URL, headers=lead(db)).status_code == 404


def test_should_say_nothing_is_declared_before_anyone_saves(client, db):
    body = client.get(URL, headers=lead(db)).json()
    assert body["active"] is None and body["draft"] is None and body["basis"] == "inferred"


def test_should_keep_a_draft_and_report_what_it_loosens(client, db):
    saved = save(client, developer(db), OPEN)
    assert saved.status_code == 200
    assert saved.json()["draft"]["revision"] == 1
    assert any("GET /api/orders/{id}" in line for line in saved.json()["loosens"])
    assert client.get(URL, headers=lead(db)).json()["active"] is None  # a draft changes no scan


def test_should_refuse_a_document_that_cannot_be_applied_without_echoing_it(client, db):
    bad = {**OWNER_ONLY, "rules": [{"method": "GET", "path": "no-slash", "audience": "owner"}]}
    answer = save(client, developer(db), bad)
    assert answer.status_code == 422


def test_should_refuse_a_stale_revision(client, db):
    headers = developer(db)
    assert save(client, headers, OWNER_ONLY).status_code == 200
    assert save(client, headers, OPEN, revision=0).status_code == 409


def test_should_let_a_lead_activate_a_restriction_they_wrote_themselves(client, db):
    headers = lead(db)
    save(client, headers, OWNER_ONLY)
    done = activate(client, headers)
    assert done.status_code == 200 and done.json()["active"]["number"] == 1
    view = client.get(URL, headers=headers).json()
    assert view["basis"] == "declared" and view["draft"] is None


def test_should_refuse_a_loosening_approved_by_one_of_its_editors(client, db):
    headers = lead(db)
    save(client, headers, OPEN)
    refused = activate(client, headers)
    assert refused.status_code == 403
    assert "someone who did not edit" in refused.json()["detail"]
    assert client.get(URL, headers=headers).json()["active"] is None


def test_should_refuse_it_even_when_a_colleague_made_the_last_edit(client, db):
    author, other = lead(db), developer(db)
    save(client, author, OPEN)
    save(client, other, {**OPEN, "roles": [{"name": "user"}, {"name": "support"}]}, revision=1)
    assert activate(client, author, revision=2).status_code == 403


def test_should_let_a_second_person_activate_a_loosening(client, db):
    save(client, developer(db), OPEN)
    done = activate(client, lead(db))
    assert done.status_code == 200
    assert done.json()["active"]["loosens"]


def test_should_not_let_a_developer_or_an_agent_activate(client, db):
    save(client, developer(db), OWNER_ONLY)
    assert activate(client, developer(db)).status_code == 403
    agent = issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")
    assert activate(client, agent).status_code == 403


def test_should_activate_only_the_revision_that_was_reviewed(client, db):
    save(client, developer(db), OWNER_ONLY)
    assert activate(client, lead(db), revision=7).status_code == 409


def test_should_hide_another_tenants_repository(client, db):
    outsider = issue(db, "globex", UserRole.SECURITY_LEAD)
    assert client.get(URL, headers=outsider).status_code == 404
    assert save(client, outsider, OWNER_ONLY).status_code == 404


def test_should_serve_results_only_with_their_own_repository(client, db):
    db.access_results.docs.append(
        {"tenant_id": "acme", "repo_id": "repo-2", "scan_id": "scan-2", "kind": "undeclared", "method": "GET",
         "path": "/x", "actor": "secondary"}
    )  # fmt: skip
    wrong = client.get(f"{URL}/results?scan_id=scan-2", headers=lead(db))
    assert wrong.status_code == 404
    right = client.get("/api/repositories/repo-2/access-policy/results?scan_id=scan-2", headers=lead(db))
    assert right.status_code == 200
    assert right.json()["counts"] == {"undeclared": 1}
    assert "tenant_id" not in right.json()["items"][0]


def test_should_export_the_active_version_as_yaml(client, db):
    headers = lead(db)
    save(client, headers, OWNER_ONLY)
    activate(client, headers)
    out = client.get(f"{URL}/export", headers=headers)
    assert out.status_code == 200 and "audience: owner" in out.text


def test_should_build_a_draft_from_a_scan_without_accepting_what_it_saw(client, db):
    seen = {"tenant_id": "acme", "repo_id": "repo-1", "scan_id": "scan-1", "kind": "undeclared",
            "test_id": "FK-BL001", "method": "GET", "path": "/api/posts/{id}", "actor": "secondary",
            "outcome": "confirmed", "refused": False}  # fmt: skip
    db.access_results.docs.append(seen)
    made = client.post(f"{URL}/draft/from-scan", headers=developer(db), json={"scan_id": "scan-1"})
    assert made.status_code == 200, made.text
    rule = made.json()["draft"]["document"]["rules"][0]
    assert (rule["path"], rule["audience"]) == ("/api/posts/{id}", "unspecified")
    assert made.json()["suggestions"][0]["audience"] == "signed_in"
    assert made.json()["loosens"] == []
    assert (
        client.post(f"{URL}/draft/from-scan", headers=developer(db), json={"scan_id": "scan-2"}).status_code
        == 404
    )
