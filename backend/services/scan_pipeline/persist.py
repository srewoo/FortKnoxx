"""Store scan findings and write the terminal scan record."""

from __future__ import annotations

import logging
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from services import hidden_findings, scan_queue
from services.scan_state import (
    REPOSITORY_IGNORE_FILE,
    ScanState,
    derive_terminal_status,
    scanner_runs_from_details,
)
from services.scoring import calculate_compliance_score, calculate_quality_score, security_score_for
from utils import checkout_links, checkout_remotes

from .refine import Refined

logger = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def iso_dates(docs: list[dict]) -> list[dict]:
    for doc in docs:
        if isinstance(doc.get("created_at"), datetime):
            doc["created_at"] = doc["created_at"].isoformat()
    return docs


async def store_findings(db: Any, refined: Refined, quality: list[dict], compliance: list[dict]) -> None:
    # Confirmed findings and the needs-review tier (already tagged) share a collection.
    for collection, docs in (
        (db.vulnerabilities, refined.vulnerabilities + refined.review_findings),
        (db.quality_issues, quality),
        (db.compliance_issues, compliance),
    ):
        if docs:
            await collection.insert_many(iso_dates(docs))


def _licenses_checked(report: Any) -> bool:
    """Without a finished Syft run there is no license data, which is not a perfect score."""
    return (report.scanner_details.get("syft") or {}).get("status") == "success"


def _scores(vulns: list[dict], quality: list[dict], compliance: list[dict]) -> dict:
    return {
        "security_score": security_score_for(vulns),
        "quality_score": calculate_quality_score(quality),
        "compliance_score": calculate_compliance_score(compliance),
    }


def _ignore_yml_reasons(suppressed: list[dict]) -> list[dict]:
    hidden = sum(str(v.get("suppressed_reason", "")).startswith("ignore.yml:") for v in suppressed)
    if not hidden:
        return []
    detail = f"The repository's .fortknoxx/ignore.yml hid {hidden} findings."
    return [{"scanner": "fortknoxx", "reason": REPOSITORY_IGNORE_FILE, "detail": detail}]


def _score_unproven(reasons: list[dict], required_scanners: tuple[str, ...]) -> bool:
    """Part of what a security score stands for was not checked."""
    promised = {name.lower() for name in required_scanners}
    if promised:
        return any(reason["scanner"] in promised for reason in reasons)
    # Both core engines off: a tool with no input still reads as a success, so
    # after any failure nothing shows that the code was looked at.
    return any(reason["reason"] == "failed" for reason in reasons)


def build_completion(
    report: Any,
    refined: Refined,
    counts: dict,
    quality: list[dict],
    compliance: list[dict],
    results: dict[str, list],
    *,
    required_scanners: tuple[str, ...],
    total_files: int,
    removed_links: int = 0,
) -> dict:
    """The ``$set`` for a finished scan. A crashed or missing required scanner
    makes the scan PARTIAL, never clean (SIE section 7.7)."""
    state, reasons = derive_terminal_status(report.scanner_details, required_scanners=required_scanners)
    if removed_links:
        reasons.append(checkout_links.status_reason(removed_links))
    completion = {
        "status": state.value,
        "status_reasons": reasons + refined.config_problems + _ignore_yml_reasons(refined.suppressed),
        "scanner_runs": scanner_runs_from_details(report.scanner_details),
        "completed_at": _now(),
        "total_files": total_files,
        "vulnerabilities_count": len(refined.vulnerabilities),
        **hidden_findings.for_scan_document(refined.suppressed),
        **hidden_findings.summary(refined),
        "review_count": len(refined.review_findings),
        "dataflow_verification": refined.dataflow_counts,
        "review_stats": refined.review_stats,
        "quality_issues_count": len(quality),
        "compliance_issues_count": len(compliance),
        **{f"{sev}_count": counts.get(sev, 0) for sev in ("critical", "high", "medium", "low")},
        **_scores(refined.vulnerabilities, quality, compliance),
        **({} if _licenses_checked(report) else {"compliance_score": None}),
        "scan_results": {name: len(found) for name, found in results.items()},
        "execution_report": report.to_dict(),
    }
    if _score_unproven(reasons, required_scanners):
        completion["security_score"] = None
    if state is ScanState.FAILED:  # no result is not a perfect score
        completion.update(
            error_message="Nothing was checked: no scanning engine ran to the end",
            security_score=None,
            quality_score=None,
            compliance_score=None,
        )
    return completion


def count_files(repo_path: str) -> int:
    return sum(1 for p in Path(repo_path).rglob("*") if p.is_file())


def cleanup(repo_path: str) -> None:
    checkout_remotes.forget(repo_path)
    checkout_links.forget(repo_path)
    if os.path.exists(repo_path):
        shutil.rmtree(repo_path, ignore_errors=True)


def count_severities(findings: list[dict]) -> dict[str, int]:
    counts = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    for finding in findings:
        severity = str(finding.get("severity") or "").lower()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


async def _end(db: Any, scan_id: str, update: dict) -> None:
    """The last write of a scan. Raises ScanTakenAway if it was cancelled or given to another worker."""
    await scan_queue.write(db, scan_id, {**update, "lease": None})


async def finish_scan(db: Any, scan_id: str, completion: dict) -> None:
    await _end(db, scan_id, completion)


async def mark_ended(
    db: Any, repo_id: str | None, scan_id: str, state: str, message: str, report: Any = None
) -> None:
    """Terminal write for a scan that did not finish normally (timeout or error).

    ``repo_id`` None: a pull request scan, which says nothing about the repository's status.
    """
    update = {"status": state, "completed_at": _now(), "error_message": message}
    if report is not None:
        update["execution_report"] = report.to_dict()
    await _end(db, scan_id, update)
    if repo_id is not None:
        await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": state}})


async def finish(db: Any, repo_id: str, scan_id: str, completion: dict) -> None:
    await _end(db, scan_id, completion)
    await db.repositories.update_one(
        {"id": repo_id}, {"$set": {"last_scan": _now(), "scan_status": completion["status"]}}
    )
    log = logger.info if completion["status"] == ScanState.COMPLETED.value else logger.warning
    log(
        "Scan %s finished as %s with %d vulnerabilities",
        scan_id,
        completion["status"],
        completion["vulnerabilities_count"],
    )
