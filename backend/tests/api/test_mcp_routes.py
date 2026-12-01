"""Tests for new MCP-facing backend routes in api.routes.findings and api.routes.scans."""

from __future__ import annotations


def test_get_vulnerability_by_id_returns_finding_and_404_when_missing(client, fake_db):
    assert client.get("/api/vulnerabilities/by-id/missing").status_code == 404

    fake_db.vulnerabilities.insert(
        {
            "id": "v-100",
            "repo_id": "repo-1",
            "scan_id": "scan-1",
            "file_path": "app.py",
            "line_start": 12,
            "line_end": 12,
            "severity": "high",
            "category": "sqli",
            "owasp_category": "A03",
            "title": "SQL Injection",
            "description": "Unsanitized input",
            "detected_by": "Semgrep",
        }
    )
    resp = client.get("/api/vulnerabilities/by-id/v-100")
    assert resp.status_code == 200
    assert resp.json()["id"] == "v-100"
    assert resp.json()["title"] == "SQL Injection"


def test_get_scan_coverage_returns_ledger(client, fake_db):
    fake_db.scans.insert(
        {
            "id": "scan-cov-1",
            "repo_id": "repo-1",
            "status": "completed",
            "started_at": "2026-05-04T00:00:00+00:00",
            "scan_results": {"Semgrep": [{"id": "1"}]},
        }
    )
    resp = client.get("/api/scans/detail/scan-cov-1/coverage")
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] == "scan-cov-1"
    assert body["scan_completeness"] == "COMPLETE"
    assert body["scanners_executed"][0]["name"] == "Semgrep"


def test_get_active_policies_returns_deterministic_thresholds(client):
    resp = client.get("/api/policies/active")
    assert resp.status_code == 200
    body = resp.json()
    assert body["allow_ai_suppression"] is False
    assert body["dast_block_ssrf"] is True
    assert "critical" in body["fail_on_severities"]


def test_dast_scan_blocks_ssrf_and_unregistered_repo(client, fake_db):
    # Unregistered repo -> 404
    r1 = client.post("/api/scans/unknown-repo/dast", json={"target_url": "https://example.com"})
    assert r1.status_code == 404

    # Registered repo with SSRF attempt -> 400
    fake_db.repositories.insert({"id": "repo-dast", "target_url": "https://staging.example.com"})
    r2 = client.post("/api/scans/repo-dast/dast", json={"target_url": "http://169.254.169.254/latest"})
    assert r2.status_code == 400
