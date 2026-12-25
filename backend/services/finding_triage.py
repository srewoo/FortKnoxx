"""Human triage lifecycle for findings (SIE spec §9.2).

    NEW -> OPEN -> NEEDS_TRIAGE / CONFIRMED -> REMEDIATION -> RESOLVED
                \\-> FALSE_POSITIVE
                \\-> ACCEPTED_RISK -> EXPIRY_REVIEW

Rules enforced here (deterministic, never by an LLM):
  * ACCEPTED_RISK needs owner, reason, a future expiry (<= 365 days) and a
    stored approval with the ``accept_risk`` action for the finding's repo.
  * FALSE_POSITIVE needs a reason; REMEDIATION needs an owner.
  * A dismissal waiting for a second person (services.dismissal_review) shows the
    requested status but stays in the release gate.
  * An acceptance past its expiry is treated as EXPIRY_REVIEW everywhere,
    even before the background sweep rewrites the stored status, so an
    expired acceptance can never keep a finding out of the release gate.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any


class TriageStatus(StrEnum):
    NEW = "new"
    OPEN = "open"
    NEEDS_TRIAGE = "needs_triage"
    CONFIRMED = "confirmed"
    REMEDIATION = "remediation"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    EXPIRY_REVIEW = "expiry_review"


T = TriageStatus
_TRANSITIONS: dict[TriageStatus, frozenset[TriageStatus]] = {
    T.NEW: frozenset({T.OPEN, T.NEEDS_TRIAGE, T.CONFIRMED, T.FALSE_POSITIVE, T.ACCEPTED_RISK}),
    T.OPEN: frozenset({T.NEEDS_TRIAGE, T.CONFIRMED, T.FALSE_POSITIVE, T.ACCEPTED_RISK}),
    T.NEEDS_TRIAGE: frozenset({T.OPEN, T.CONFIRMED, T.FALSE_POSITIVE, T.ACCEPTED_RISK}),
    T.CONFIRMED: frozenset({T.REMEDIATION, T.RESOLVED, T.ACCEPTED_RISK}),
    T.REMEDIATION: frozenset({T.RESOLVED, T.CONFIRMED}),
    T.RESOLVED: frozenset({T.OPEN}),
    T.FALSE_POSITIVE: frozenset({T.OPEN}),
    T.ACCEPTED_RISK: frozenset({T.EXPIRY_REVIEW, T.OPEN, T.REMEDIATION}),
    T.EXPIRY_REVIEW: frozenset({T.ACCEPTED_RISK, T.REMEDIATION, T.OPEN}),
}

# Statuses that take a finding out of the release gate.
GATE_EXEMPT: frozenset[TriageStatus] = frozenset({T.FALSE_POSITIVE, T.RESOLVED, T.ACCEPTED_RISK})
MAX_ACCEPTANCE_DAYS = 365


class TriageError(ValueError):
    """Illegal transition or missing required field."""


def _parse_dt(value: str | datetime) -> datetime:
    dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def stored_status(finding: Mapping[str, Any]) -> TriageStatus:
    try:
        return TriageStatus(str(finding.get("triage_status") or T.OPEN))
    except ValueError:
        return T.OPEN


def effective_status(finding: Mapping[str, Any], now: datetime | None = None) -> TriageStatus:
    """Stored status, except an expired acceptance reads as EXPIRY_REVIEW."""
    status = stored_status(finding)
    if status == T.ACCEPTED_RISK:
        expires = (finding.get("risk_acceptance") or {}).get("expires_at")
        if not expires or _parse_dt(expires) <= (now or datetime.now(UTC)):
            return T.EXPIRY_REVIEW
    return status


def pending_dismissal(finding: Mapping[str, Any]) -> Mapping[str, Any] | None:
    record = finding.get("dismissal")
    return record if record and record.get("state") == "pending" else None


def settled_status(finding: Mapping[str, Any]) -> str | None:
    """The stored status that somebody entitled to decide it has actually decided."""
    record = pending_dismissal(finding)
    return record.get("previous_status") if record else finding.get("triage_status")


def is_gate_exempt(finding: Mapping[str, Any], now: datetime | None = None) -> bool:
    if pending_dismissal(finding):
        return False
    return effective_status(finding, now) in GATE_EXEMPT


def plan_transition(
    finding: Mapping[str, Any],
    target: TriageStatus,
    *,
    actor: str,
    reason: str | None = None,
    owner: str | None = None,
    due_date: str | None = None,
    expires_at: str | None = None,
    approval_id: str | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate a transition and return ``($set update, audit event)``.

    Approval *validity* is checked by the caller (it needs the database);
    this function only checks that one was supplied when required.
    """
    now = now or datetime.now(UTC)
    current = effective_status(finding, now)
    if target != current and target not in _TRANSITIONS[current]:
        raise TriageError(f"Cannot move finding from {current.value} to {target.value}")

    reason = (reason or "").strip() or None
    update: dict[str, Any] = {"triage_status": target.value, "triage_updated_at": now.isoformat()}
    if target in {T.FALSE_POSITIVE, T.ACCEPTED_RISK} and (not reason or len(reason) < 10):
        raise TriageError(f"{target.value} requires a reason of at least 10 characters")
    if target in {T.REMEDIATION, T.ACCEPTED_RISK} and not owner:
        raise TriageError(f"{target.value} requires an owner")

    if target == T.ACCEPTED_RISK:
        if not expires_at:
            raise TriageError("accepted_risk requires expires_at")
        expiry = _parse_dt(expires_at)
        if expiry <= now or expiry > now + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise TriageError(f"expires_at must be in the future and within {MAX_ACCEPTANCE_DAYS} days")
        if not approval_id:
            raise TriageError("accepted_risk requires authorization_id (an accept_risk approval)")
        update["risk_acceptance"] = {
            "owner": owner,
            "reason": reason,
            "approval_id": approval_id,
            "accepted_by": actor,
            "accepted_at": now.isoformat(),
            "expires_at": expiry.isoformat(),
        }

    if owner is not None:
        update["triage_owner"] = owner
    if reason is not None:
        update["triage_reason"] = reason
    if due_date is not None:
        update["triage_due_date"] = _parse_dt(due_date).isoformat()

    event = {
        "finding_id": finding.get("id"),
        "repo_id": finding.get("repo_id"),
        "from": current.value,
        "to": target.value,
        "actor": actor,
        "reason": reason,
        "approval_id": approval_id,
        "at": now.isoformat(),
    }
    return update, event


async def sweep_expired_acceptances(db: Any, now: datetime | None = None) -> int:
    """Move every lapsed ACCEPTED_RISK finding to EXPIRY_REVIEW; returns count."""
    now_iso = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
    result = await db.vulnerabilities.update_many(
        {"triage_status": T.ACCEPTED_RISK.value, "risk_acceptance.expires_at": {"$lte": now_iso}},
        {"$set": {"triage_status": T.EXPIRY_REVIEW.value, "triage_updated_at": now_iso}},
    )
    return int(getattr(result, "modified_count", 0) or 0)


async def run_expiry_sweeper(db: Any, *, interval_seconds: int = 3600) -> None:
    """Background loop for the app lifespan. Errors are logged, never fatal."""
    import asyncio
    import logging

    log = logging.getLogger(__name__)
    while True:
        try:
            moved = await sweep_expired_acceptances(db)
            if moved:
                log.info("Moved %d lapsed risk acceptance(s) to expiry_review", moved)
        except Exception:  # noqa: BLE001 - next tick retries; reads already treat lapsed as expired
            log.exception("Risk-acceptance expiry sweep failed")
        await asyncio.sleep(interval_seconds)
