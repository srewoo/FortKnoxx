"""A live scan's numbers: real severity counts, no invented scores, and no early "complete"."""

from __future__ import annotations

from typing import Any

from api.schemas.scans import Scan
from services.live_counts import finding_counts
from services.live_run import LiveRun

_STARTED = "2026-05-04T00:00:00+00:00"


def _live_scan(**fields: Any) -> dict[str, Any]:
    return {"id": "live-1", "repo_id": "repo-1", "scan_type": "dast", "started_at": _STARTED, **fields}


def test_should_count_the_severity_of_confirmed_findings_only():
    findings = [
        {"severity": "high"},
        {"severity": "HIGH", "triage_tier": "needs_review"},
        {"severity": "critical"},
        {"severity": "info"},
    ]
    counts = finding_counts(findings)
    assert counts["vulnerabilities_count"] == 3
    assert counts["review_count"] == 1
    assert (counts["critical_count"], counts["high_count"], counts["medium_count"], counts["low_count"]) == (
        1,
        1,
        0,
        0,
    )


def test_should_store_severity_counts_and_no_score_for_a_live_scan_with_one_high_finding():
    run = LiveRun(db=None, scan_id="live-1", repo_id="repo-1", control=None, ledger=None)  # type: ignore[arg-type]
    run.findings = [{"severity": "high", "title": "Another user's order can be read"}]
    counts = run.counts()
    assert counts["high_count"] == 1
    assert counts["critical_count"] == 0
    assert not {"security_score", "quality_score", "compliance_score"} & set(counts)


def test_should_serve_a_live_scan_without_scores(client, fake_db):
    fake_db.scans.insert(
        _live_scan(
            status="completed",
            vulnerabilities_count=1,
            high_count=1,
            critical_count=0,
            medium_count=0,
            low_count=0,
        )
    )
    body = client.get("/api/scans/detail/live-1").json()
    assert body["high_count"] == 1
    assert body["security_score"] is None
    assert body["quality_score"] is None
    assert body["compliance_score"] is None


def test_should_serve_counts_nobody_recorded_as_null_not_zero(client, fake_db):
    fake_db.scans.insert(_live_scan(status="completed"))
    body = client.get("/api/scans/detail/live-1").json()
    assert [body[f"{level}_count"] for level in ("critical", "high", "medium", "low")] == [None] * 4
    assert body["hidden_total"] is None
    assert body["vulnerabilities_count"] is None, "a total nobody recorded is not zero issues"


def test_should_start_a_code_scan_with_zero_counts_and_default_scores():
    stored = Scan.new_code_scan(repo_id="repo-1", profile=None).model_dump()
    assert [stored[f"{level}_count"] for level in ("critical", "high", "medium", "low")] == [0] * 4
    assert (stored["security_score"], stored["quality_score"], stored["compliance_score"]) == (0, 100, 100)
    assert stored["hidden_total"] is None
    assert stored["vulnerabilities_count"] == 0


def test_should_not_call_a_running_scan_complete(client, fake_db):
    fake_db.scans.insert(
        {
            "id": "run-1",
            "repo_id": "repo-1",
            "status": "running",
            "started_at": _STARTED,
            "scan_results": {"Semgrep": []},
        }
    )
    body = client.get("/api/scans/detail/run-1/coverage").json()
    assert body["final"] is False
    assert body["scan_completeness"] == "IN_PROGRESS"


def test_should_not_call_a_running_scan_complete_from_its_stored_ledger(client, fake_db):
    ledger = {
        "scan_id": "run-2",
        "scan_completeness": "COMPLETE",
        "scanners_executed": [],
        "scanners_failed_or_skipped": [],
    }
    fake_db.scans.insert(_live_scan(id="run-2", status="running", coverage_ledger=ledger))
    body = client.get("/api/scans/detail/run-2/coverage").json()
    assert body["final"] is False
    assert body["scan_completeness"] == "IN_PROGRESS"


def test_should_mark_the_coverage_of_an_ended_scan_final(client, fake_db):
    fake_db.scans.insert(
        {
            "id": "done-1",
            "repo_id": "repo-1",
            "status": "completed",
            "started_at": _STARTED,
            "scan_results": {"Semgrep": []},
        }
    )
    body = client.get("/api/scans/detail/done-1/coverage").json()
    assert body["final"] is True
    assert body["scan_completeness"] == "COMPLETE"
