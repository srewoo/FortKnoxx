"""One odd stored finding must not hide the rest of a scan's results."""

from __future__ import annotations

import pytest

BASE = {
    "repo_id": "r1",
    "scan_id": "s1",
    "created_at": "2026-12-22T11:05:09+00:00",
    "title": "t",
    "severity": "medium",
}
ODD = {**BASE, "id": "odd", "scanner": "osv-scanner", "description": "d", "file_path": "go.mod"}
DECIMAL = {
    **BASE,
    **{
        "id": "decimal",
        "description": "d",
        "file_path": "a.go",
        "line_start": 1,
        "line_end": 1,
        "category": "c",
    },
    **{"owasp_category": "A05", "detected_by": "snyk", "risk_score": 43.7},
}


@pytest.mark.parametrize("path", ["s1", "s1/review", "repo/r1"])
def test_lists_survive_incomplete_and_decimal_findings(client, fake_db, path):
    tier = {"triage_tier": "needs_review"} if path.endswith("review") else {}
    fake_db.vulnerabilities.insert({**ODD, **tier}, {**DECIMAL, **tier})
    resp = client.get(f"/api/vulnerabilities/{path}")
    assert resp.status_code == 200
    by_id = {v["id"]: v for v in resp.json()}
    assert by_id["odd"]["detected_by"] == "osv-scanner"
    assert by_id["decimal"]["risk_score"] == 43.7


def test_single_incomplete_finding(client, fake_db):
    fake_db.vulnerabilities.insert(dict(ODD))
    assert client.get("/api/vulnerabilities/by-id/odd").status_code == 200
