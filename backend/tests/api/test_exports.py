"""SARIF, CycloneDX, OpenVEX and DefectDojo over the API."""

from __future__ import annotations

import httpx
import pytest

from api import deps
from api.routes import exports
from auth.models import UserRole
from exporters import openvex, sarif
from services import sbom_store
from tests.api.memdb import MemDB
from tests.api.tenancy_support import issue as _issue
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures


@pytest.fixture
def lead(client, db):
    db.scans.docs[0].update(status="partial", status_reasons=[{"scanner": "gosec", "reason": "failed"}])
    return _issue(db, "acme", UserRole.SECURITY_LEAD)


def test_sarif_says_that_the_scan_was_incomplete(client, db, lead):
    run = client.get("/api/scans/detail/scan-1/sarif", headers=lead).json()["runs"][0]
    assert run["results"]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "gosec" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_a_running_scan_has_no_export(client, db, lead):
    db.scans.docs[0]["status"] = "running"
    assert client.get("/api/scans/detail/scan-1/sarif", headers=lead).status_code == 409


def test_findings_of_one_rule_share_it():
    finding = {"rule_id": "py.sqli", "title": "t", "severity": "high", "file_path": "a.py", "line_start": 1}
    run = sarif.export([{**finding, "id": "1", "fingerprint": "f1"}, {**finding, "id": "2"}])["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["py.sqli"]
    assert run["results"][0]["partialFingerprints"] == {"fortknoxx/v1": "f1"}


DEPENDENCY = {"category": "dependency", "package": "lodash", "installed_version": "4.0.0", "cve_id": "CVE-2024-12345",
              "file_path": "package-lock.json", "fixed_version": "4.1.0"}  # fmt: skip


@pytest.mark.parametrize(
    ("extra", "status"),
    [
        ({}, "under_investigation"),
        ({"reachable": False}, "under_investigation"),  # a scanner's guess is not a promise
        ({"triage_status": "false_positive", "triage_reason": "not used"}, "not_affected"),
        ({"triage_status": "confirmed"}, "affected"),
        ({"triage_status": "resolved"}, "fixed"),
    ],
)
def test_vex_only_a_person_can_say_not_affected(extra, status):
    code = {"category": "sast", "title": "x", "cwe": "CWE-79"}
    (statement,) = openvex.export([{**DEPENDENCY, **extra}, code], document_id="urn:x")["statements"]
    assert statement["status"] == status
    assert statement["products"] == [{"@id": "pkg:npm/lodash@4.0.0"}]


@pytest.mark.asyncio
async def test_a_scan_without_syft_keeps_the_package_list():
    db = MemDB()
    await sbom_store.save(db, "r", "s1", b'{"bomFormat":"CycloneDX"}')
    assert await sbom_store.load(db, "r") == b'{"bomFormat":"CycloneDX"}'
    await sbom_store.save(db, "r", "s2", None)
    assert await sbom_store.load(db, "r") == b'{"bomFormat":"CycloneDX"}'
    await sbom_store.save(db, "r", "s3", b"{}")
    assert await sbom_store.load(db, "r") == b"{}" and len(db.sboms.docs) == 1


def test_defectdojo(client, db, lead, monkeypatch):
    store = {}

    class Manager:
        async def get_setting(self, _category, key):
            return store.get(key)

        async def set_setting(self, _category, key, value, encrypt):
            assert encrypt
            store[key] = value

    sent = []

    async def import_scan(self, **kwargs):
        sent.append((self.base_url, kwargs))
        if len(sent) > 1:
            request = httpx.Request("POST", self.base_url)
            raise httpx.HTTPStatusError("no", request=request, response=httpx.Response(403, request=request))

    monkeypatch.setattr(exports.DefectDojoClient, "import_scan", import_scan)
    client.app.dependency_overrides[deps.get_settings_manager] = Manager
    try:
        admin = _issue(db, "acme", UserRole.ADMIN)
        send = "/api/scans/scan-1/exports/defectdojo"
        assert client.post(send, headers=lead).status_code == 409
        body = {"base_url": "http://169.254.169.254/x", "api_token": "0123456789", "engagement_id": 4}
        assert client.put("/api/settings/defectdojo", headers=admin, json=body).status_code == 400
        body["base_url"] = "https://10.0.0.5/"
        saved = client.put("/api/settings/defectdojo", headers=admin, json=body)
        assert saved.status_code == 200 and "0123456789" not in saved.text
        assert client.post(send, headers=lead).status_code == 200
        assert sent[0][0] == "https://10.0.0.5" and sent[0][1]["engagement_id"] == 4
        assert client.post(send, headers=lead).status_code == 502
    finally:
        client.app.dependency_overrides.pop(deps.get_settings_manager)
