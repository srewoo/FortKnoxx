"""Image scans over HTTP (ADR-032): who may ask, what is refused, what a list shows."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from scanners import trivy_image
from scanners.trivy_image import ImageScanFailed
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures

URL = "/api/repositories/repo-1/images/scans"
DIGEST = "sha256:" + "d" * 64
REPORT = {
    "Metadata": {"ImageID": "sha256:" + "1" * 64, "RepoDigests": [f"ghcr.io/owner/app@{DIGEST}"]},
    "Results": [{"Target": "os", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "musl", "InstalledVersion": "1", "FixedVersion": "2",
         "Severity": "HIGH", "Title": "t"}]}],
}  # fmt: skip


@pytest.fixture(autouse=True)
def feature_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "image_scan")
    monkeypatch.setattr(trivy_image, "scan_reference", lambda reference: REPORT)


def dev(db):
    return issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])


def test_should_not_exist_while_the_feature_is_off(client, db, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert client.get(URL, headers=dev(db)).status_code == 404
    assert client.post(URL, headers=dev(db), json={"reference": "nginx"}).status_code == 404


def test_should_scan_an_image_and_list_it_with_its_digest_and_counts(client, db):
    made = client.post(URL, headers=dev(db), json={"reference": "ghcr.io/owner/app:1"})
    assert made.status_code == 202
    assert made.json()["reference"] == "ghcr.io/owner/app:1" and made.json()["status"] == "queued"
    body = client.get(URL, headers=dev(db)).json()
    row = body["data"][0]
    assert body["meta"]["total"] == 1 and "ghcr.io" in body["meta"]["registries"]
    assert row["status"] == "completed" and row["image"]["digest"] == DIGEST
    assert (row["vulnerabilities_count"], row["high_count"], row["critical_count"]) == (1, 1, 0)
    stored = [f for f in db.vulnerabilities.docs if f["scan_id"] == made.json()["scan_id"]]
    assert stored[0]["tenant_id"] == "acme" and stored[0]["package"] == "musl"
    scan = client.get(f"/api/scans/detail/{made.json()['scan_id']}", headers=dev(db))
    assert scan.status_code == 200 and scan.json()["image"]["digest"] == DIGEST
    assert scan.json()["security_score"] is None


def test_should_show_a_failed_scan_with_its_reason_and_no_counts(client, db, monkeypatch):
    def refuse(reference):
        raise ImageScanFailed(
            "auth_needed", "The registry asked for a login; FortKnoxx scans public images only"
        )

    monkeypatch.setattr(trivy_image, "scan_reference", refuse)
    assert client.post(URL, headers=dev(db), json={"reference": "ghcr.io/owner/private"}).status_code == 202
    row = client.get(URL, headers=dev(db)).json()["data"][0]
    assert row["status"] == "failed" and row["image"]["failure"] == "auth_needed"
    assert "asked for a login" in row["error_message"]
    assert row["vulnerabilities_count"] is None and row["critical_count"] is None


@pytest.mark.parametrize(
    "reference",
    ["127.0.0.1:5000/app", "169.254.169.254/latest", "--input=/etc/passwd", "https://ghcr.io/owner/app",
     "evil.example.com/owner/app"],
)  # fmt: skip
def test_should_refuse_a_reference_before_anything_is_stored_or_started(client, db, monkeypatch, reference):
    def never(reference_text):
        raise AssertionError("the tool must not start")

    monkeypatch.setattr(trivy_image, "scan_reference", never)
    before = len(db.scans.docs)
    refused = client.post(URL, headers=dev(db), json={"reference": reference})
    assert refused.status_code == 400 and isinstance(refused.json()["detail"], str)
    assert len(db.scans.docs) == before


def test_should_refuse_unknown_fields_and_an_empty_reference(client, db):
    assert client.post(URL, headers=dev(db), json={"reference": "nginx", "insecure": True}).status_code == 422
    assert client.post(URL, headers=dev(db), json={"reference": ""}).status_code == 422


def test_should_not_let_a_read_only_role_start_a_scan(client, db):
    viewer = issue(db, "acme", UserRole.AUDITOR, repos=["repo-1"])
    assert client.post(URL, headers=viewer, json={"reference": "nginx"}).status_code == 403
    assert client.get(URL, headers=viewer).status_code == 200


def test_should_hide_another_tenants_repository_and_its_image_scans(client, db):
    assert client.post(URL, headers=dev(db), json={"reference": "ghcr.io/owner/app:1"}).status_code == 202
    other = issue(db, "globex", UserRole.SECURITY_LEAD)
    assert client.get(URL, headers=other).status_code == 404
    assert client.post(URL, headers=other, json={"reference": "nginx"}).status_code == 404
    mine = "/api/repositories/repo-3/images/scans"
    assert client.get(mine, headers=other).json()["data"] == []


def test_should_keep_a_token_bound_to_one_repository_out_of_another(client, db):
    bound = issue(db, "acme", UserRole.DEVELOPER, repos=["repo-2"])
    assert client.get(URL, headers=bound).status_code in (403, 404)
    assert client.post(URL, headers=bound, json={"reference": "nginx"}).status_code in (403, 404)


def test_should_need_a_token(client):
    assert client.get(URL).status_code == 401
