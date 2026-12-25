"""End a scan that did not finish with what its finished scanners stored."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

from services import scan_queue
from services.scan_state import ScanState
from utils.scanner_health import ScanExecutionReport

from . import checkpoints, persist
from .refine import Refined, refine, unrefined
from .tracking import ScanContext

logger = logging.getLogger(__name__)

_TRIAGE_S = 300
_GONE = "/nonexistent-checkout"  # never "": the triage would read files of the current directory
_WHY = {
    ScanState.TIMED_OUT: "the scan reached its time limit",
    ScanState.CANCELLED: "the scan was cancelled",
    ScanState.FAILED: "the scan ended before this scanner was done",
}


def _report(scan_id: str, plan: dict, saved: dict, why: str) -> ScanExecutionReport:
    report = ScanExecutionReport(scan_id=scan_id)
    for name in plan["expected"]:
        done = saved.get(name)
        if done is None:
            report.record_scanner_result(name, success=False, error_message=f"Not finished: {why}")
            continue
        report.record_scanner_result(
            name,
            success=done.detail["status"] == "success",
            skipped=done.detail["status"] == "skipped",
            findings_count=done.detail.get("findings_count", 0),
        )
        report.scanner_details[name] = done.detail
    return report


async def _triage(vulns: list[dict], ctx: ScanContext, db: Any) -> Refined:
    try:
        return await asyncio.wait_for(refine(vulns, ctx, db), _TRIAGE_S)
    except Exception:  # untriaged findings are better than none
        logger.exception("Triage of scan %s failed; storing the findings as found", ctx.scan_id)
        return unrefined(vulns, ctx.repo_path)


def _guard(state: ScanState) -> dict[str, Any]:
    """Filter for the scan's own document: still ours to end as ``state``."""
    if state is ScanState.CANCELLED:
        return {**scan_queue.still_held(), "status": ScanState.CANCELLED.value}
    return scan_queue.still_held()


def _pull_requests() -> Any:
    """Imported late: that package clones through this one."""
    from services.pull_requests import results

    return results


async def _completion(
    db: Any, scan: dict, state: ScanState, plan: dict, saved: dict, repo_path: str | None
) -> tuple[Refined, list, list, dict]:
    report = _report(scan["id"], plan, saved, _WHY[state])
    ctx = ScanContext(
        repo_id=scan["repo_id"], scan_id=scan["id"], repo_path=repo_path or _GONE,
        settings=None, limits=None, repo_stats=None, report=report, ended_early=True,
    )  # fmt: skip
    found = [saved[name] for name in plan["expected"] if name in saved]
    vulns, quality, compliance = (
        [doc for one in found for doc in one.findings[bucket]] for bucket in checkpoints.BUCKETS
    )
    pull_requests = _pull_requests()
    changes = pull_requests.changes_from(plan["changes"])
    if changes:  # a pull request: only what it touches, and code style and licences are not its job
        vulns, quality, compliance = pull_requests.in_changed_files(vulns, changes), [], []
    refined = await _triage(vulns, ctx, db)
    new = await pull_requests.choose(db, scan["repo_id"], refined, changes) if changes else None
    completion = persist.build_completion(
        report,
        refined,
        persist.count_severities(refined.vulnerabilities if new is None else new),
        quality,
        compliance,
        {name: [None] * done.detail.get("findings_count", 0) for name, done in saved.items()},
        required_scanners=tuple(plan.get("required") or ()),
        total_files=len(changes.files) if changes else persist.count_files(repo_path) if repo_path else 0,
    )
    if new is not None:
        completion.update(pull_requests.counts(refined, new))
    return refined, quality, compliance, completion


async def _replace_findings(db: Any, scan: dict, refined: Refined, quality: list, compliance: list) -> None:
    """A half-finished write of the same findings goes first."""
    if scan.get("scan_type") == "pull_request":
        await db.pull_request_findings.delete_many({"scan_id": scan["id"]})
        return await _pull_requests().store(db, refined)
    for collection in (db.vulnerabilities, db.quality_issues, db.compliance_issues):
        await collection.delete_many({"scan_id": scan["id"]})
    await persist.store_findings(db, refined, quality, compliance)


async def _discard(db: Any, scan_id: str, refined: Refined, quality: list, compliance: list) -> None:
    """Take back exactly what was just written: the scan is gone or another worker's."""
    found = refined.vulnerabilities + refined.review_findings
    for collection, docs in (
        (db.vulnerabilities, found),
        (db.pull_request_findings, found),
        (db.quality_issues, quality),
        (db.compliance_issues, compliance),
    ):
        ids = [doc["id"] for doc in docs if doc.get("id")]
        await collection.delete_many({"scan_id": scan_id, "id": {"$in": ids}})


async def _write_end(db: Any, scan_id: str, state: ScanState, completion: dict) -> ScanState | None:
    """The state the scan was ended in; None if it is not ours to end any more."""
    written = await db.scans.update_one({"id": scan_id, **_guard(state)}, {"$set": completion})
    if written.matched_count:
        return state
    if state is ScanState.CANCELLED:
        return None
    # Cancelled while the findings were being triaged: the person's decision stands.
    kept = {k: v for k, v in completion.items() if k not in ("error_message", "completed_at")}
    kept["status"] = ScanState.CANCELLED.value
    cancelled = {"id": scan_id, **_guard(ScanState.CANCELLED)}
    written = await db.scans.update_one(cancelled, {"$set": kept})
    return ScanState.CANCELLED if written.matched_count else None


async def _keep_lease(db: Any, scan_id: str, state: ScanState) -> None:
    """Triage takes minutes: the worker's sweep must not start on the same scan meanwhile."""
    leased = {"id": scan_id, **_guard(state), "lease.until": {"$exists": True}}
    await db.scans.update_one(leased, {"$set": {"lease.until": time.time() + scan_queue.LEASE_S + 60}})


async def _store(
    db: Any, repo_id: str | None, scan_id: str, state: ScanState, message: str, repo_path: str | None
) -> bool:
    plan, saved = await checkpoints.load(db, scan_id)
    scan = await db.scans.find_one({"id": scan_id, **_guard(state)}, {"_id": 0})
    if not plan or not scan or scan.get("scanner_runs") is not None:
        return False
    if scan.get("scan_type") == "pull_request" and not plan["changes"]:
        return False  # without them nothing says which findings are the pull request's
    await _keep_lease(db, scan_id, state)
    refined, quality, compliance, completion = await _completion(db, scan, state, plan, saved, repo_path)
    await _replace_findings(db, scan, refined, quality, compliance)
    completion.update(
        status=state.value,
        # A score of an unfinished scan would read as a grade of the code.
        security_score=None,
        quality_score=None,
        compliance_score=None,
        error_message=scan.get("error_message") or message,
        completed_at=scan.get("completed_at") or datetime.now(UTC).isoformat(),
        lease=None,
    )
    ended = await _write_end(db, scan_id, state, completion)
    if ended is None:
        await _discard(db, scan_id, refined, quality, compliance)
        return False
    if repo_id is not None:
        await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": ended.value}})
    await checkpoints.delete(db, scan_id)
    logger.warning(
        "Scan %s ended as %s with %d findings kept", scan_id, ended.value, len(refined.vulnerabilities)
    )
    return True


async def _store_logged(
    db: Any, repo_id: str | None, scan_id: str, state: ScanState, message: str, repo_path: str | None
) -> bool:
    try:
        return await _store(db, repo_id, scan_id, state, message, repo_path)
    except Exception:
        logger.exception("Could not store what scan %s had found", scan_id)
        return False


async def finish(
    db: Any,
    repo_id: str | None,
    scan_id: str,
    state: ScanState,
    message: str,
    *,
    repo_path: str | None = None,
) -> bool:
    """False if nothing was stored, or the scan is not this task's to end.

    One cancel (the worker noticing the person's cancel) lets the storing end
    before it takes effect; a second one stops it.
    """
    storing = asyncio.create_task(_store_logged(db, repo_id, scan_id, state, message, repo_path))
    try:
        return await asyncio.shield(storing)
    except asyncio.CancelledError:
        try:
            await asyncio.wait({storing})
        finally:
            storing.cancel()  # no effect once it has ended
        raise
