"""Shared by the dismissal review tests: who asks, who decides, and what the gate says."""

from __future__ import annotations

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


def gate(client: Any, headers: dict[str, str], scan_id: str = "scan-1") -> dict[str, Any]:
    return client.get(f"/api/scans/detail/{scan_id}/gate", headers=headers).json()


def dismiss(
    client: Any, headers: dict[str, str], body: dict[str, str] = FALSE_POSITIVE, fid: str = "vuln-1"
) -> Any:
    return client.patch(f"/api/findings/{fid}", headers=headers, json=body)


def review(client: Any, headers: dict[str, str], request_id: str, decision: str, **extra: str) -> Any:
    body = {"request_id": request_id, "decision": decision, **extra}
    return client.post("/api/findings/vuln-1/dismissal-review", headers=headers, json=body)
