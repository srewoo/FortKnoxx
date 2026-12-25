"""Stored, scoped, expiring approvals (SIE spec §7.6, §8.4, §10.1 ``approvals``).

WHY: production verification used to accept *any* non-empty
``authorization_id`` string. An approval is now a server-side record with
an approver, a scope (repository + environment + allowed actions), a reason
and an expiry. Callers present its id; the server re-checks every field.

Who may approve: principals listed in ``FORTKNOXX_APPROVER_TOKEN_IDS``
(comma-separated 12-char token handles, as logged by ``auth.api_auth``).
Unset means nobody can approve — production actions stay closed by default.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

# "pentest": an agent-driven live run; such an approval starts one run and is then used up.
# "dast" alone lets a production scan read; changing data and sending attack traffic are named separately.
APPROVABLE_ACTIONS = frozenset({"verify", "dast", "dast_write", "dast_active", "accept_risk", "pentest"})
Environment = Literal["development", "staging", "production"]
MAX_TTL_HOURS = 24 * 7


class ApprovalError(PermissionError):
    """The presented approval does not authorise the requested action."""


def approver_token_ids() -> frozenset[str]:
    raw = os.environ.get("FORTKNOXX_APPROVER_TOKEN_IDS", "")
    return frozenset(t.strip() for t in raw.split(",") if t.strip())


def can_approve(principal_token_id: str) -> bool:
    return principal_token_id in approver_token_ids()


def build_approval(
    *,
    repo_id: str,
    environment: str,
    actions: list[str],
    reason: str,
    ttl_hours: int,
    approver: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    unknown = set(actions) - APPROVABLE_ACTIONS
    if unknown or not actions:
        raise ValueError(f"actions must be a non-empty subset of {sorted(APPROVABLE_ACTIONS)}")
    if not 1 <= ttl_hours <= MAX_TTL_HOURS:
        raise ValueError(f"ttl_hours must be between 1 and {MAX_TTL_HOURS}")
    now = now or datetime.now(UTC)
    return {
        "id": f"appr_{uuid.uuid4().hex}",
        "scope": {"repo_id": repo_id, "environment": environment, "actions": sorted(set(actions))},
        "approver": approver,
        "reason": reason,
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(hours=ttl_hours)).isoformat(),
        "revoked_at": None,
        "revoked_by": None,
        "used_by_scan": None,
    }


def check_approval(
    approval: dict[str, Any] | None,
    *,
    repo_id: str,
    environment: str,
    action: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return the approval if it covers ``action`` on ``repo_id``/``environment``.

    Every failure raises the same generic message so callers cannot probe
    which approval ids exist or why one was rejected.
    """
    now = now or datetime.now(UTC)
    if not approval:
        raise ApprovalError("authorization_id is not a valid approval for this action")
    scope = approval.get("scope") or {}
    expires_at = datetime.fromisoformat(approval["expires_at"])
    valid = (
        approval.get("revoked_at") is None
        and expires_at > now
        and scope.get("repo_id") == repo_id
        and scope.get("environment") == environment
        and action in (scope.get("actions") or [])
    )
    if not valid:
        raise ApprovalError("authorization_id is not a valid approval for this action")
    return approval


async def require_approval(
    db: Any,
    authorization_id: str | None,
    *,
    repo_id: str,
    environment: str,
    action: str,
) -> dict[str, Any]:
    """Load ``authorization_id`` and check it; raises ``ApprovalError``."""
    if not authorization_id:
        raise ApprovalError(f"authorization_id required for {action} in {environment}")
    approval = await db.approvals.find_one({"id": authorization_id}, {"_id": 0})
    return check_approval(approval, repo_id=repo_id, environment=environment, action=action)
