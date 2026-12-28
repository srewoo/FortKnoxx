"""Test reports over HTTP (ADR-028): who may make, read, sign and withdraw one."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.test_report.fixtures import finding, live_scan

URL = "/api/repositories/repo-1/test-reports"
SIGN = {"reviewer_name": "Dana Reviewer", "title": "Security lead", "organisation": "Acme",
        "attack_perspective": "external"}  # fmt: skip


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, db):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "test_report")
    db.scans.docs.append({**live_scan(), "tenant_id": "acme"})
    db.vulnerabilities.docs.append({**finding("f-high"), "tenant_id": "acme"})


def lead(db):
    return issue(db, "acme", UserRole.SECURITY_LEAD)


def make(client, headers, scan_id="scan-live", **more):
    return client.post(URL, headers=headers, json={"scan_id": scan_id, **more})


def test_should_not_exist_while_the_feature_is_off(client, db, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert client.get(URL, headers=lead(db)).status_code == 404


def test_should_make_a_draft_and_say_what_blocks_signing(client, db):
    made = make(client, lead(db))
    assert made.status_code == 201
    body = made.json()
    assert body["status"] == "draft" and body["version"] == 1 and len(body["content_sha256"]) == 64


def test_should_refuse_a_scan_that_has_not_ended(client, db):
    db.scans.docs.append({"id": "scan-run", "repo_id": "repo-1", "tenant_id": "acme", "status": "running",
                          "scan_type": "dast"})  # fmt: skip
    assert make(client, lead(db), "scan-run").status_code == 409


def test_should_refuse_a_pull_request_scan(client, db):
    db.scans.docs.append({"id": "scan-pr", "repo_id": "repo-1", "tenant_id": "acme", "status": "completed",
                          "scan_type": "pull_request"})  # fmt: skip
    assert make(client, lead(db), "scan-pr").status_code == 409


def test_should_serve_html_as_a_download_with_a_content_policy(client, db):
    report = make(client, lead(db)).json()
    got = client.get(f"{URL}/{report['id']}?format=html", headers=lead(db))
    assert got.status_code == 200 and "attachment" in got.headers["content-disposition"]
    assert "sandbox" in got.headers["content-security-policy"] and got.headers["cache-control"] == "no-store"
    assert "This is not a penetration test." in got.text


def test_should_say_plainly_that_pdf_is_not_available(client, db):
    report = make(client, lead(db)).json()
    got = client.get(f"{URL}/{report['id']}?format=pdf", headers=lead(db))
    assert got.status_code == 503 and "PDF renderer unavailable" in got.json()["detail"]


def test_should_not_let_the_person_who_started_the_scan_sign(client, db):
    headers = lead(db)
    token_id = db.api_tokens.docs[-1]["_id"]
    db.scans.docs[-1]["engagement"] = {**db.scans.docs[-1]["engagement"],
                                       "requested_by": {"person": f"token:{token_id}"}}  # fmt: skip
    report = make(client, headers).json()
    refused = client.post(f"{URL}/{report['id']}/sign-off", headers=headers,
                          json={**SIGN, "reviewed_finding_ids": ["f-high"]})  # fmt: skip
    assert refused.status_code == 409 and any("started the scan" in r for r in refused.json()["detail"])


def test_should_not_sign_while_a_high_finding_is_unreviewed(client, db):
    report = make(client, lead(db)).json()
    refused = client.post(f"{URL}/{report['id']}/sign-off", headers=lead(db), json=SIGN)
    assert refused.status_code == 409 and any("F-001" in r for r in refused.json()["detail"])


def test_should_not_sign_a_report_whose_engagement_was_not_recorded(client, db):
    db.scans.docs[-1].pop("engagement")
    report = make(client, lead(db)).json()
    refused = client.post(f"{URL}/{report['id']}/sign-off", headers=lead(db),
                          json={**SIGN, "reviewed_finding_ids": ["f-high"]})  # fmt: skip
    assert refused.status_code == 409 and any("not recorded" in r for r in refused.json()["detail"])


def test_should_sign_into_a_new_version_that_never_changes(client, db):
    report = make(client, lead(db)).json()
    signed = client.post(f"{URL}/{report['id']}/sign-off", headers=lead(db),
                         json={**SIGN, "reviewed_finding_ids": ["f-high"]})  # fmt: skip
    assert signed.status_code == 200 and signed.json()["version"] == 2
    first = client.get(f"{URL}/{signed.json()['id']}?format=html", headers=lead(db)).text
    db.vulnerabilities.docs[-1]["title"] = "changed after signing"
    again = client.get(f"{URL}/{signed.json()['id']}?format=html", headers=lead(db)).text
    assert first == again and "reviewed by Dana Reviewer" in first and "self-asserted" in first


def test_should_not_sign_after_a_finding_was_decided(client, db):
    report = make(client, lead(db)).json()
    db.vulnerabilities.docs[-1]["triage_status"] = "false_positive"
    refused = client.post(f"{URL}/{report['id']}/sign-off", headers=lead(db),
                          json={**SIGN, "reviewed_finding_ids": ["f-high"]})  # fmt: skip
    assert refused.status_code == 409 and any("new draft" in r for r in refused.json()["detail"])
    assert client.get(URL, headers=lead(db)).json()["data"][0]["stale"] is True


def test_should_not_let_a_developer_or_an_agent_sign(client, db):
    report = make(client, lead(db)).json()
    body = {**SIGN, "reviewed_finding_ids": ["f-high"]}
    developer = issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    agent = issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")
    assert client.post(f"{URL}/{report['id']}/sign-off", headers=developer, json=body).status_code == 403
    assert client.post(f"{URL}/{report['id']}/sign-off", headers=agent, json=body).status_code == 403


def test_should_erase_a_withdrawn_report(client, db):
    report = make(client, lead(db)).json()
    done = client.post(
        f"{URL}/{report['id']}/void", headers=lead(db), json={"reason": "it holds a customer name"}
    )
    assert done.status_code == 200
    stored = next(d for d in db.test_reports.docs if d["id"] == report["id"])
    assert stored["document"] is None and stored["content_sha256"]
    assert client.get(f"{URL}/{report['id']}", headers=lead(db)).status_code == 410


def test_should_hide_reports_from_another_tenant_and_another_repository(client, db):
    report = make(client, lead(db)).json()
    outsider = issue(db, "globex", UserRole.SECURITY_LEAD)
    assert client.get(f"{URL}/{report['id']}", headers=outsider).status_code in (403, 404)
    assert (
        client.get(f"/api/repositories/repo-2/test-reports/{report['id']}", headers=lead(db)).status_code
        == 404
    )
    assert client.post("/api/repositories/repo-2/test-reports", headers=lead(db),
                       json={"scan_id": "scan-live"}).status_code == 404  # fmt: skip


def test_should_keep_a_signed_report_when_its_scan_is_deleted(client, db):
    report = make(client, lead(db)).json()
    signed = client.post(f"{URL}/{report['id']}/sign-off", headers=lead(db),
                         json={**SIGN, "reviewed_finding_ids": ["f-high"]}).json()  # fmt: skip
    make(client, lead(db))
    assert client.delete("/api/scans/scan-live", headers=lead(db)).status_code == 200
    left = [d["id"] for d in db.test_reports.docs]
    assert left == [signed["id"]]
    assert client.get(f"{URL}/{signed['id']}?format=html", headers=lead(db)).status_code == 200
