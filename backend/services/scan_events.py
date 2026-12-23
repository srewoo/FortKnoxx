"""Tell subscribed webhooks that a scan has ended."""

from __future__ import annotations

import logging
from typing import Any

from services.scan_state import ScanState, normalize_status
from services.webhooks import dispatch_webhook_event

logger = logging.getLogger(__name__)

_COUNTS = (
    "vulnerabilities_count",
    "critical_count",
    "high_count",
    "medium_count",
    "low_count",
    "review_count",
)
_FINISHED = (ScanState.COMPLETED, ScanState.PARTIAL)


async def announce(db: Any, scan_id: str) -> None:
    """Send ``scan.completed`` or ``scan.failed``. A broken receiver never affects the scan."""
    try:
        scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
        state = normalize_status((scan or {}).get("status"))
        if not scan or state is ScanState.CANCELLED:
            return
        payload = {
            "scan_id": scan_id,
            "repo_id": scan["repo_id"],
            "status": state.value,
            "scan_type": scan.get("scan_type") or "repository",
            "commit_sha": scan.get("commit_sha"),
            "error": scan.get("error_message"),
            **{name: scan.get(name, 0) for name in _COUNTS},
        }
        event = "scan.completed" if state in _FINISHED else "scan.failed"
        await dispatch_webhook_event(db, event, payload)
    except Exception:  # notifications are best effort, but never silent
        logger.exception("Could not send webhooks for scan %s", scan_id)
