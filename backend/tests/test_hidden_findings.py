"""Everything removed between the scanners and the list is stored with its stage and reason."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from auth.models import UserRole
from services import hidden_findings
from services.scan_pipeline import persist
from tests.api.tenancy_support import ADMIN_ENV, issue, tenancy_client, tenancy_db  # noqa: F401
from tests.triage_support import database, ignore_rule, offline, run_refine, sqli  # noqa: F401 - fixture
from utils.scanner_health import ScanExecutionReport

RULES = ignore_rule("xss", "accepted in the admin pages")


def _findings():
    return [
        sqli(11),
        sqli(11, id="again"),
        sqli(13, cwe="CWE-79", category="python.xss"),
        sqli(2, id="test", file_path="tests/test_app.py"),
        sqli(0, id="dummy", category="secret", suppressed_reason="placeholder: the value is a dummy"),
        sqli(
            4,
            id="vendored",
            file_path="vendor/x.py",
            severity="low",
            cwe=None,
            category="style",
            title="long line",
        ),
    ]


@pytest.mark.asyncio
async def test_each_removal_is_stored_with_its_stage(tmp_path, offline):  # noqa: F811
    (tmp_path / ".fortknoxx").mkdir()
    (tmp_path / ".fortknoxx" / "ignore.yml").write_text(RULES)
    db = database()
    refined = await run_refine(tmp_path, _findings(), db)
    await hidden_findings.store(db, "s", "r", refined)
    rows = db.hidden_findings.docs
    assert sorted(r["stage"] for r in rows) == [
        "deduplication", "ignore_rule", "path_filter", "placeholder", "test_code",
    ]  # fmt: skip
    assert all(r["reason"] and r["scan_id"] == "s" and r["repo_id"] == "r" for r in rows)
    report = ScanExecutionReport(scan_id="s")
    completion = persist.build_completion(
        report, refined, {}, [], [], {}, required_scanners=(), total_files=1
    )
    assert completion["hidden_total"] == 5
    assert completion["hidden_counts"]["deduplication"] == 1


@pytest.mark.asyncio
async def test_more_than_a_thousand_are_all_kept(tmp_path, offline):  # noqa: F811
    db = database()
    refined = await run_refine(tmp_path, [sqli(11, id=str(n)) for n in range(1203)], db)
    await hidden_findings.store(db, "s", "r", refined)
    assert len(db.hidden_findings.docs) == 1202
    assert hidden_findings.summary(refined)["hidden_total"] == 1202


def _rows(n, stage, tenant="acme", repo=1):
    return [
        {"tenant_id": tenant, "repo_id": f"repo-{repo}", "scan_id": f"scan-{repo}", "stage": stage,
         "seq": seq, "reason": "why", "title": f"{stage}-{seq}"}
        for seq in range(n)
    ]  # fmt: skip


def test_the_api_pages_filters_and_counts(client: TestClient, db):
    db.hidden_findings.docs += _rows(3, "dataflow") + _rows(2, "deduplication")
    headers = issue(db, "acme", UserRole.ADMIN)
    body = client.get("/api/vulnerabilities/scan-1/hidden?limit=2&offset=2", headers=headers).json()
    assert body["meta"] == {
        "limit": 2, "offset": 2, "returned": 2, "total": 5,
        "counts_by_stage": {"dataflow": 3, "deduplication": 2},
    }  # fmt: skip
    assert "tenant_id" not in body["data"][0]
    only = client.get("/api/vulnerabilities/scan-1/hidden?stage=deduplication", headers=headers).json()
    assert [r["stage"] for r in only["data"]] == ["deduplication"] * 2 and only["meta"]["total"] == 2
    assert client.get("/api/vulnerabilities/scan-1/hidden?stage=nope", headers=headers).status_code == 422
    assert client.get("/api/vulnerabilities/scan-1/hidden?limit=501", headers=headers).status_code == 422
    other = issue(db, "globex", UserRole.ADMIN)
    assert client.get("/api/vulnerabilities/scan-1/hidden", headers=other).status_code == 404


def test_deleting_a_scan_deletes_its_hidden_findings(client: TestClient, db):
    db.hidden_findings.docs += _rows(2, "dataflow") + _rows(1, "dataflow", repo=2)
    assert client.delete("/api/scans/scan-1", headers=issue(db, "acme", UserRole.ADMIN)).status_code == 200
    assert [r["scan_id"] for r in db.hidden_findings.docs] == ["scan-2"]


def test_deleting_a_repository_deletes_its_hidden_findings(client: TestClient, db):
    db.hidden_findings.docs += _rows(2, "dataflow") + _rows(1, "dataflow", repo=2)
    headers = issue(db, "acme", UserRole.ADMIN)
    assert client.delete("/api/repositories/repo-1", headers=headers).status_code == 200
    assert [r["scan_id"] for r in db.hidden_findings.docs] == ["scan-2"]
