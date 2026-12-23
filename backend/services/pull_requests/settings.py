"""Pull request checks of one repository: its webhook address, secret and what a push does."""

from __future__ import annotations

import secrets
from typing import Any

from services.stored_secrets import seal, unseal

FIELD = "pull_request_checks"


def public_view(repo: dict[str, Any]) -> dict[str, Any]:
    saved = repo.get(FIELD) or {}
    return {
        "enabled": bool(saved),
        "path": f"/api/hooks/git/{saved['hook_id']}" if saved else None,
        "scan_on_push": bool(saved.get("scan_on_push")),
    }


async def enable(db: Any, repo_id: str, *, scan_on_push: bool) -> dict[str, Any]:
    """Create a new address and secret. The secret is only ever returned here."""
    secret = secrets.token_urlsafe(32)
    saved = {"hook_id": secrets.token_urlsafe(24), "secret": seal(secret), "scan_on_push": scan_on_push}
    await db.repositories.update_one({"id": repo_id}, {"$set": {FIELD: saved}})
    return {**public_view({FIELD: saved}), "secret": secret}


async def disable(db: Any, repo_id: str) -> None:
    await db.repositories.update_one({"id": repo_id}, {"$set": {FIELD: None}})


async def repo_for_hook(raw_db: Any, hook_id: str) -> tuple[dict[str, Any], str] | None:
    """The repository behind an address and its secret, in whichever tenant."""
    repo = await raw_db.repositories.find_one({f"{FIELD}.hook_id": hook_id}, {"_id": 0})
    return (repo, unseal(repo[FIELD]["secret"]) or "") if repo else None
