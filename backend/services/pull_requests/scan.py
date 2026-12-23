"""Scan the head of a pull request and report only what it brings in."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from services import scan_queue
from services.git_tokens import git_host
from services.scan_pipeline import clone_repository, persist
from services.scan_pipeline.repo_clone import CloneError, head_commit
from services.scan_pipeline.runner import analyse, prepare
from services.scan_queue import checkout_name
from services.scan_state import ScanState
from utils.scan_limits import get_scan_limits
from utils.scanner_health import ScanExecutionReport

from .changes import Changes, read_changes
from .enqueue import CATEGORIES
from .mutes import ignore_new_mutes, restore_scan_config
from .publish import publish_pending, publish_result
from .select import NEW, Known, in_changed_files, select

logger = logging.getLogger(__name__)

FINDINGS = "pull_request_findings"


async def known_findings(db: Any, repo_id: str) -> Known | None:
    """Findings of the last finished repository scan, including those in review."""
    last = await db.scans.find_one(
        {
            "repo_id": repo_id,
            "scan_type": None,  # also matches documents without the field
            "status": {"$in": [ScanState.COMPLETED.value, ScanState.PARTIAL.value]},
        },
        {"_id": 0, "id": 1},
        sort=[("started_at", -1)],
    )
    if not last:
        return None
    wanted = dict.fromkeys(("fingerprint", "file_path", "cwe", "rule_id", "category", "code_snippet"), 1)
    rows = await db.vulnerabilities.find({"scan_id": last["id"]}, {"_id": 0, **wanted}).to_list(50_000)
    return Known.of(rows)


async def _analyse(db: Any, scan: dict[str, Any], path: str, changes: Changes, report: Any) -> None:
    ctx = await prepare(db, scan["repo_id"], scan["id"], path, report, "fast", CATEGORIES)
    analysis = await analyse(
        db, ctx, keep=lambda found: in_changed_files(found, changes), is_main_branch=False
    )
    known = await known_findings(db, scan["repo_id"])
    refined = analysis.refined
    refined.vulnerabilities = select(refined.vulnerabilities, changes, known)
    refined.review_findings = select(refined.review_findings, changes, known)
    new = [f for f in refined.vulnerabilities if f["pull_request_role"] == NEW]
    findings = refined.vulnerabilities + refined.review_findings
    await scan_queue.write(db, scan["id"], {"related_count": 0})  # still ours?
    if findings:
        await db[FINDINGS].insert_many(persist.iso_dates(findings))
    completion = persist.build_completion(
        report, refined, persist.count_severities(new), [], [], analysis.results,
        required_scanners=tuple(scan["job"].get("required") or ()), total_files=len(changes.files),
    )  # fmt: skip
    completion["vulnerabilities_count"] = len(new)
    completion["related_count"] = len(refined.vulnerabilities) - len(new)
    await persist.finish_scan(db, scan["id"], completion)


async def _run(db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None, name: str) -> None:
    pull = scan["pull_request"]
    head = pull["head_sha"] or pull["head_ref"]
    changes = await read_changes(repo["url"], token, pull["base_ref"], head, name)
    path = await clone_repository(repo["url"], token, head, name, has_wanted_history=False)
    report = ScanExecutionReport(scan_id=scan["id"])
    try:
        ignored = restore_scan_config(path, changes)
        muted = ignore_new_mutes(path, changes)
        facts = {
            "commit_sha": await head_commit(path),
            "changed_files": sorted(changes.files)[:5000],
            "pull_request.merge_base": changes.merge_base,
            "pull_request.ignored_config": ignored,
            "pull_request.ignored_mutes": muted,
        }
        await scan_queue.write(db, scan["id"], facts)
        await _analyse(db, scan, path, changes, report)
    finally:
        persist.cleanup(path)


async def scan_pull_request(db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None) -> None:
    limit = scan["job"].get("timeout_s") or get_scan_limits().total_scan_timeout
    await publish_pending(db, scan, repo, token)
    try:
        await asyncio.wait_for(_run(db, scan, repo, token, checkout_name(scan)), timeout=limit)
    except TimeoutError:
        message = f"The scan took longer than {limit} seconds"
        await persist.mark_ended(db, None, scan["id"], ScanState.TIMED_OUT.value, message)
    except scan_queue.ScanTakenAway:
        raise
    except CloneError as exc:
        await persist.mark_ended(db, None, scan["id"], ScanState.FAILED.value, str(exc))
    except Exception:
        logger.exception("Pull request scan %s of %s failed", scan["id"], git_host(repo["url"]))
        message = "The scan failed because of an internal error"
        await persist.mark_ended(db, None, scan["id"], ScanState.FAILED.value, message)
    await publish_result(db, scan["id"], repo, token)
