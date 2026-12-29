"""Shared by the dismissal review tests: who asks, who decides, and what the gate says."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from auth.models import UserRole
from tests.api.tenancy_support import issue

REASON = "The input is a constant"
FALSE_POSITIVE = {"status": "false_positive", "reason": REASON}


def developer(db: Any) -> dict[str, str]:
    return issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])


def lead(db: Any) -> dict[str, str]:
    return issue(db, "acme", UserRole.SECURITY_LEAD)


def agent(db: Any) -> dict[str, str]:
    return issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")


def owns_last_token(db: Any, user_id: str) -> None:
    """A token naming an owner works only while that owner exists and could issue it."""
    token = db.api_tokens.docs[-1]
    token["user_id"] = user_id
    if not any(u["_id"] == user_id for u in db.users.docs):
        row = {"_id": user_id, "tenant_id": token["tenant_id"], "role": "admin"}
        db.users.docs.append({**row, "last_login_at": datetime.now(UTC)})


def gate(client: Any, headers: dict[str, str], scan_id: str = "scan-1") -> dict[str, Any]:
    return client.get(f"/api/scans/detail/{scan_id}/gate", headers=headers).json()


def dismiss(
    client: Any, headers: dict[str, str], body: dict[str, str] = FALSE_POSITIVE, fid: str = "vuln-1"
) -> Any:
    return client.patch(f"/api/findings/{fid}", headers=headers, json=body)


def review(client: Any, headers: dict[str, str], request_id: str, decision: str, **extra: str) -> Any:
    body = {"request_id": request_id, "decision": decision, **extra}
    return client.post("/api/findings/vuln-1/dismissal-review", headers=headers, json=body)
