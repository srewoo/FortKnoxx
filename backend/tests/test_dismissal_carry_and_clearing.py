"""A requested dismissal across scans: what the next scan inherits, and when "fixed" needs no reviewer."""

from __future__ import annotations

import asyncio

import pytest

from engines.triage.evidence_gate import review_reason
from services import triage_effects
from services.triage_memory import apply_decisions, rule_accuracy
from tests.api.memdb import MemDB


def _decision(**over):
    return {"fingerprint": "fp", "detected_by": "Semgrep", "category": "a.b", "triage_status": "false_positive",
            "triage_reason": "constant input", "triage_updated_at": "2026-12-01", **over}  # fmt: skip


def _pending(status="false_positive", previous="open"):
    return {"id": "dis_1", "state": "pending", "status": status, "previous_status": previous}


def _fresh(**over):
    return {"fingerprint": "fp", "severity": "critical", "detected_by": "Semgrep", "file_path": "a.py",
            "line_start": 1, "code_snippet": "x", **over}  # fmt: skip


def test_a_request_stays_a_request_on_the_next_scan():
    fresh = _fresh()
    apply_decisions([fresh], [_decision(dismissal=_pending())])
    assert fresh["dismissal"]["state"] == "pending"
    assert review_reason(fresh) is None  # stays in the results, so the gate sees it


def test_requests_do_not_teach_that_a_rule_is_noisy():
    rows = [_decision(fingerprint=str(n), rule_id="r", dismissal=_pending()) for n in range(6)]
    assert rule_accuracy(rows) == []


def test_a_pending_resolved_is_not_inherited_as_resolved():
    fresh = _fresh()
    decision = _decision(triage_status="resolved", dismissal=_pending("resolved", "confirmed"))
    apply_decisions([fresh], [decision])
    assert fresh["triage_status"] == "confirmed" and not fresh.get("dismissal")


@pytest.mark.parametrize(("severity", "carried"), [("critical", False), ("low", True)])
def test_a_dismissal_nobody_reviewed_does_not_cover_a_finding_that_now_blocks(severity, carried):
    fresh = _fresh(severity=severity)
    apply_decisions([fresh], [_decision(dismissal={"state": "not_required"})])
    assert (fresh.get("triage_status") == "false_positive") is carried


# ------------------------------------------------------------------ "fixed"


def _db(later: dict | None = None, *, found: list | None = None) -> MemDB:
    db = MemDB()
    base = {"repo_id": "r", "branch": "main", "status": "completed", "suppressed_count": 0,
            "scanner_runs": [{"name": "semgrep", "status": "completed"}]}  # fmt: skip
    db.scans.docs.append({**base, "id": "old", "started_at": "2026-12-01T00:00:00+00:00"})
    db.scans.docs.append({**base, "id": "new", "started_at": "2026-12-02T00:00:00+00:00", **(later or {})})
    db.vulnerabilities.docs.append(
        {
            **_fresh(),
            "id": "f",
            "repo_id": "r",
            "scan_id": "old",
            "cwe": "CWE-89",
            "triage_status": "resolved",
            "dismissal": {**_pending("resolved", "confirmed"), "requested_by": "dev"},
        }  # fmt: skip
    )
    for n, row in enumerate(found or []):
        db.vulnerabilities.docs.append({"id": f"n{n}", "repo_id": "r", "scan_id": "new", **row})
    return db


def _cleared(db: MemDB) -> bool:
    from services.dismissal_clearing import clear_fixed

    asyncio.run(clear_fixed(db, "new"))
    return db.vulnerabilities.docs[0]["dismissal"]["state"] == "approved"


def test_a_later_completed_scan_without_the_finding_clears_it(monkeypatch):
    audited: list[dict] = []

    async def record_audit(**entry):
        audited.append(entry)

    monkeypatch.setattr(triage_effects, "record_audit", record_audit)
    db = _db()
    assert _cleared(db) is True
    assert db.vulnerabilities.docs[0]["dismissal"]["decided_by"] == "scan:new"
    assert db.finding_triage_events.docs[0]["dismissal"] == "cleared_by_scan"
    assert [(a["action"], a["target_id"], a["diff"]["actor"]) for a in audited] == [
        ("finding.dismissal_approved", "f", "scan:new")
    ]


@pytest.mark.parametrize(
    "later",
    [
        {"status": "partial"},
        {"status": "failed"},
        {"branch": "other"},
        {"branch": None},
        {"scan_type": "dast"},
        {"scanner_runs": [{"name": "bandit", "status": "completed"}]},
        {"scanner_runs": [{"name": "semgrep", "status": "unavailable"}]},
        {"started_at": "2026-11-01T00:00:00+00:00"},
        {"suppressed_count": 1001, "suppressed_findings": []},
        {"suppressed_count": 1, "suppressed_findings": [{"file_path": "a.py", "cwe": "CWE-89"}]},
    ],
)
def test_nothing_less_clears_it(later):
    assert _cleared(_db(later)) is False


@pytest.mark.parametrize(
    "row",
    [
        {"fingerprint": "fp"},
        {"fingerprint": "edited-nearby", "file_path": "a.py", "cwe": "CWE-89"},
        {"fingerprint": "moved", "file_path": "b.py", "cwe": "CWE-89", "code_snippet": "x"},
        {"fingerprint": "fp", "triage_tier": "needs_review"},
    ],
)
def test_a_finding_that_is_still_reported_is_not_cleared(row):
    assert _cleared(_db(found=[row])) is False


def test_the_repository_scan_job_records_the_branch_and_clears(monkeypatch):
    from services import scan_jobs

    db = _db({"status": "running", "branch": None, "job": {"kind": "repository"}})
    scan = next(s for s in db.scans.docs if s["id"] == "new")

    async def clone(*_args):
        return "/nowhere"

    async def head(_path):
        return "a" * 40

    async def process(*_args, **_kwargs):
        scan["status"] = "completed"

    async def write(_db, scan_id, update):
        await _db.scans.update_one({"id": scan_id}, {"$set": update})

    monkeypatch.setattr(scan_jobs, "clone_repository", clone)
    monkeypatch.setattr(scan_jobs, "head_commit", head)
    monkeypatch.setattr(scan_jobs, "process_scan_with_timeout", process)
    monkeypatch.setattr(scan_jobs.scan_queue, "write", write)
    monkeypatch.setattr(scan_jobs.scan_queue, "checkout_name", lambda _scan: "x")
    asyncio.run(scan_jobs._scan_repository(db, scan, {"id": "r", "url": "u", "branch": "main"}, None))
    scan = next(s for s in db.scans.docs if s["id"] == "new")
    assert scan["branch"] == "main"
    assert db.vulnerabilities.docs[0]["dismissal"]["state"] == "approved"


@pytest.mark.parametrize(("profile", "carried"), [("standard", False), ("quick", True)])
def test_the_scan_pipeline_judges_inherited_dismissals_by_its_own_policy(profile, carried):
    from services.scan_pipeline.refine import _remember_decisions
    from services.scan_pipeline.tracking import ScanContext

    db = MemDB()
    db.scans.docs.append({"id": "s", "repo_id": "r", "profile": profile})
    db.vulnerabilities.docs.append(
        {**_decision(dismissal={"state": "not_required"}), "repo_id": "r", "scan_id": "old"}
    )
    ctx = ScanContext("r", "s", "/nowhere", None, None, None, None)
    fresh = _fresh(severity="high")
    asyncio.run(_remember_decisions([fresh], ctx, db))
    assert (fresh.get("triage_status") == "false_positive") is carried
