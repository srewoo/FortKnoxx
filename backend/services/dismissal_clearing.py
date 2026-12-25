"""A requested "resolved" needs no reviewer once a later scan proves the finding is gone (ADR-020).

Gone means: a completed scan of the same repository and branch, in which every
scanner that found it ran successfully, reports nothing that could be it, not
even as a suppressed or needs-review finding. Anything less leaves the request
waiting for a person. Pull request and live scans never clear a request: they
look at only part of the code or the application.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any

from fastapi import BackgroundTasks

from engines.triage.advisories import advisory_ids, is_dependency, package_of
from engines.triage.cwe_map import normalise_cwe
from services.dismissal_apply import settle
from services.finding_triage import TriageStatus as T
from services.scan_state import ScanState

logger = logging.getLogger(__name__)

_MAX_FINDINGS = 50_000


def _name(scanner: Any) -> str:
    """Findings say "OSV-Scanner", scan records "osv_scanner"."""
    return re.sub(r"[^a-z0-9]", "", str(scanner).lower())


def _checked(finding: dict[str, Any], scan: dict[str, Any]) -> bool:
    ran = {_name(r.get("name")) for r in scan.get("scanner_runs") or [] if r.get("status") == "completed"}
    found_by = finding.get("detected_by_scanners") or [finding.get("detected_by")]
    return all(scanner and _name(scanner) in ran for scanner in found_by)


def _weakness(finding: dict[str, Any]) -> str:
    return str(normalise_cwe(finding.get("cwe")) or finding.get("rule_id") or finding.get("category"))


def _may_be(finding: dict[str, Any], other: dict[str, Any]) -> bool:
    """Deliberately generous: editing a nearby line or moving the file must not count as fixing."""
    if finding.get("fingerprint") and finding.get("fingerprint") == other.get("fingerprint"):
        return True
    if is_dependency(finding):
        return package_of(finding)[0] == package_of(other)[0] and bool(
            set(advisory_ids(finding)) & set(advisory_ids(other))
        )
    if _weakness(finding) != _weakness(other):
        return False
    snippet = finding.get("code_snippet")
    return finding.get("file_path") == other.get("file_path") or bool(
        snippet and snippet == other.get("code_snippet")
    )


async def _reported(db: Any, scan: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Everything the scan saw, or None if some of it was not kept."""
    suppressed = scan.get("suppressed_findings") or []
    if (scan.get("suppressed_count") or 0) > len(suppressed):
        return None
    rows = await db.vulnerabilities.find({"scan_id": scan["id"]}, {"_id": 0}).to_list(_MAX_FINDINGS)
    return None if len(rows) >= _MAX_FINDINGS else [*rows, *suppressed]


def _later(scan: dict[str, Any], origin: dict[str, Any] | None) -> bool:
    if not origin or origin.get("scan_type") or not origin.get("branch"):
        return False
    if origin.get("branch") != scan.get("branch"):
        return False
    return datetime.fromisoformat(str(scan["started_at"])) > datetime.fromisoformat(str(origin["started_at"]))


async def clear_fixed(db: Any, scan_id: str) -> int:
    """Approve the pending "resolved" requests that this repository scan proves; returns how many."""
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan or scan.get("scan_type") or scan.get("status") != ScanState.COMPLETED.value:
        return 0
    query = {"repo_id": scan["repo_id"], "dismissal.state": "pending", "dismissal.status": T.RESOLVED.value}
    waiting = await db.vulnerabilities.find(query, {"_id": 0}).to_list(_MAX_FINDINGS)
    if not waiting or (reported := await _reported(db, scan)) is None:
        return 0
    cleared = 0
    for finding in waiting:
        origin = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0})
        if not _later(scan, origin) or not _checked(finding, scan):
            continue
        if any(_may_be(finding, other) for other in reported):
            continue
        cleared += await settle(
            db, None, BackgroundTasks(), finding["dismissal"]["id"], approve=True,
            actor=f"scan:{scan_id}", reason="A later completed scan no longer reports it",
            kind="cleared_by_scan",
        )  # fmt: skip
    return cleared


async def clear_after_scan(db: Any, scan_id: str) -> None:
    """The scan is already stored; a failure here leaves requests waiting, which keeps the gate shut."""
    try:
        await clear_fixed(db, scan_id)
    except Exception:  # noqa: BLE001 - must not turn a finished scan into a failed one
        logger.exception("Could not clear fixed findings after scan %s", scan_id)
