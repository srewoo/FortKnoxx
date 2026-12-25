"""Tell the notification service about dismissal requests, their decisions and live-test approvals.

Telling never fails the request that caused it: the decision is stored first, and
the audit log has it either way.
"""

from __future__ import annotations

import logging
from typing import Any

from services.notify import Event, EventName, emit
from services.notify.scan_facts import kind_of

logger = logging.getLogger(__name__)


async def _tell(db: Any, event: Event) -> None:
    try:
        await emit(db, event)
    except Exception:
        logger.exception("Could not queue notification %s (%s)", event.source, event.name)


async def _about(db: Any, finding: dict[str, Any], name: EventName, source: str, status: str = "") -> None:
    repo_id = finding.get("repo_id")
    if not repo_id:
        return
    scan = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0, "scan_type": 1, "execution": 1})
    await _tell(
        db,
        Event(
            name=name,
            source=source,
            repo_id=repo_id,
            scan_id=finding.get("scan_id"),
            # A scan nobody can find counts as live: then no description is sent.
            scan_kind=kind_of(scan or {"scan_type": "unknown"}),
            status=status,
            findings=[finding],
        ),  # fmt: skip
    )


async def dismissal_requested(db: Any, finding: dict[str, Any], record: dict[str, Any] | None) -> None:
    """Only for a request that waits: a dismissal nobody has to review is not news."""
    if record and record.get("state") == "pending":
        await _about(db, finding, EventName.DISMISSAL_REVIEW, f"dismissal:{record['id']}")


async def dismissal_decided(db: Any, finding: dict[str, Any], request_id: str, *, approve: bool) -> None:
    status = "approved" if approve else "rejected"
    await _about(db, finding, EventName.DISMISSAL_DECIDED, f"dismissal:{request_id}:decided", status)


async def approval_changed(db: Any, approval: dict[str, Any], *, revoked: bool = False) -> None:
    scope = approval.get("scope") or {}
    if not scope.get("repo_id"):
        return
    name = EventName.APPROVAL_REVOKED if revoked else EventName.APPROVAL_GRANTED
    source = f"approval:{approval['id']}{':revoked' if revoked else ''}"
    event = Event(
        name=name, source=source, repo_id=scope["repo_id"], scan_kind="live",
        status=str(scope.get("environment") or ""),
    )  # fmt: skip
    await _tell(db, event)
