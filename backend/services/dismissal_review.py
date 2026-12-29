"""Who may take a finding out of the release gate (ADR-020).

A person without ``vuln:dismiss_blocking`` who marks a finding that blocks the
gate "false positive" or "resolved" only asks: the finding shows the requested
status and stays in the gate until someone else, who holds the permission,
approves. Every dismissal keeps a record in ``finding["dismissal"]``.

``FORTKNOXX_DISMISSAL_REVIEW``: ``gate_relevant`` (default), ``all`` or ``off``.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from auth.identity import may_second
from auth.permissions import allowed
from auth.principal import Principal
from auth.switches import sso_configured
from services.finding_triage import TriageError, effective_status, pending_dismissal
from services.finding_triage import TriageStatus as T
from services.release_gate import would_fail_gate
from services.scan_verdict import policy_of

PERMISSION = "vuln:dismiss_blocking"
MODES = ("gate_relevant", "all", "off")
DISMISSALS = frozenset({T.FALSE_POSITIVE, T.RESOLVED})
MIN_REASON = 10


class AwaitingReview(RuntimeError):
    """The finding has a request that must be decided or withdrawn first."""


def review_mode() -> str:
    mode = os.environ.get("FORTKNOXX_DISMISSAL_REVIEW", "").strip().lower() or MODES[0]
    if mode not in MODES:
        # Guessing what was meant could open the gate.
        raise RuntimeError(f"FORTKNOXX_DISMISSAL_REVIEW must be one of {MODES}, not {mode!r}")
    return mode


def guard_pending(finding: dict[str, Any], target: T) -> None:
    """While a request waits, the only change left is to withdraw it by reopening."""
    if pending_dismissal(finding) and target != T.OPEN:
        raise AwaitingReview(
            "A dismissal is waiting for review: approve or reject it, or reopen the finding to withdraw it"
        )


def _record(state: str, target: T, current: T, principal: Principal, reason: str | None) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    record = {
        "id": f"dis_{uuid.uuid4().hex}",
        "state": state,
        "status": target.value,
        "previous_status": current.value,
        "requested_by": principal.token_id,
        "requested_by_user": principal.user_id,
        "requested_at": now,
        # Without SSO a second token is all that can be shown, not a second person.
        "identity": "person" if sso_configured() else "token",
        "reason": reason,
    }
    if state == "approved":
        record.update(decided_by=principal.token_id, decided_at=now)
    return record


async def plan_dismissal(
    db: Any, finding: dict[str, Any], target: T, principal: Principal, reason: str | None
) -> dict[str, Any]:
    """The ``$set`` for the finding's dismissal record when it moves to ``target``."""
    # Read only for dismissals, so that a typo in it leaves the rest of triage working.
    if target not in DISMISSALS or (mode := review_mode()) == "off":
        return {"dismissal": None}
    current = effective_status(finding)
    if current == target:
        return {}  # already dismissed: nothing opens that wasn't open
    scan = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0, "profile": 1})
    blocking = would_fail_gate(finding, policy_of(scan or {}))
    needs_review = mode == "all" or blocking
    if needs_review and target == T.RESOLVED and len((reason or "").strip()) < MIN_REASON:
        raise TriageError(f"resolved requires a reason of at least {MIN_REASON} characters")
    unreviewed = "pending" if needs_review else "not_required"
    state = "approved" if allowed(principal, PERMISSION) else unreviewed
    return {"dismissal": _record(state, target, current, principal, (reason or "").strip() or None)}


def _require_second_person(record: Mapping[str, Any], principal: Principal) -> None:
    requester = record.get("requested_by_user")
    if not requester:
        raise PermissionError(
            "This request names no person, so nobody can be shown to be the second one. "
            "Ask again: reopen the finding and mark it while signed in with single sign-on."
        )
    if not may_second(requester, principal):
        raise PermissionError("Only a signed-in person, other than the requester, can approve")


def check_decision(
    finding: dict[str, Any], request_id: str, principal: Principal, *, approve: bool, reason: str | None
) -> dict[str, Any]:
    """The pending record the caller is about to decide; raises if they may not."""
    record = pending_dismissal(finding)
    if not record or record["id"] != request_id:
        raise AwaitingReview("This request is no longer waiting for review")
    same_user = principal.user_id and principal.user_id == record.get("requested_by_user")
    if principal.token_id == record.get("requested_by") or same_user:
        raise PermissionError("Nobody can decide their own dismissal request")
    if approve and sso_configured():
        _require_second_person(record, principal)
    if not approve and len((reason or "").strip()) < MIN_REASON:
        raise TriageError(f"Rejecting requires a reason of at least {MIN_REASON} characters")
    return dict(record)
