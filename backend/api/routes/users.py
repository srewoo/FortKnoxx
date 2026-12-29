"""The users of the caller's tenant (ADR-030)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.models import UserRole
from services import users as accounts
from services.audit_writer import record_audit

router = APIRouter(tags=["users"])

_SHOWN = ("email", "role", "role_source", "repo_ids", "disabled_at", "last_login_at")


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: UserRole | None = None
    repo_ids: list[str] | None = Field(default=None, max_length=500)
    disabled: bool | None = None


def _public(doc: dict[str, Any]) -> dict[str, Any]:
    return {"id": doc["_id"], "name": doc.get("display_name"), **{k: doc.get(k) for k in _SHOWN}}


async def _find(db: Any, user_id: str) -> dict[str, Any]:
    if doc := await db.users.find_one({"_id": user_id}):
        return doc
    raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")


@router.get("/users")
async def list_users(
    cursor: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    query = {"_id": {"$gt": cursor}} if cursor else {}
    docs = await db.users.find(query).sort("_id", 1).limit(limit + 1).to_list(limit + 1)
    more, docs = len(docs) > limit, docs[:limit]
    return {"data": [_public(d) for d in docs], "meta": {"next_cursor": docs[-1]["_id"] if more else None}}


async def _check_role(request: Request, db: Any, user: dict[str, Any], role: UserRole) -> None:
    runtime = getattr(request.app.state, "sso", None)
    if runtime and runtime.settings.role_map:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Roles come from your sign-in provider. Change the group there."
        )
    if role is not UserRole.ADMIN and await accounts.would_lock_out(db, user):
        raise HTTPException(status.HTTP_409_CONFLICT, "This is the last admin")


async def _check_repos(db: Any, repo_ids: list[str]) -> None:
    wanted = set(repo_ids)
    found = await db.repositories.find({"id": {"$in": sorted(wanted)}}, {"_id": 0, "id": 1}).to_list(500)
    if {r["id"] for r in found} != wanted:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")


async def _changes(
    payload: UserUpdate, request: Request, db: Any, user: dict[str, Any], by: str
) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if payload.role is not None:
        await _check_role(request, db, user, payload.role)
        changes.update(role=payload.role.value, role_source="manual")
    if payload.repo_ids is not None:
        await _check_repos(db, payload.repo_ids)
        changes["repo_ids"] = sorted(set(payload.repo_ids))
    if payload.disabled is True and not user.get("disabled_at"):
        if await accounts.would_lock_out(db, user):
            raise HTTPException(status.HTTP_409_CONFLICT, "This is the last admin")
        changes.update(disabled_at=datetime.now(UTC).isoformat(), disabled_by=by)
    if payload.disabled is False:
        changes.update(disabled_at=None, disabled_by=None)
    return changes


def _action(changes: dict[str, Any]) -> str:
    if changes.get("disabled_at"):
        return "user.disabled"
    return "user.role_changed" if "role" in changes else "user.updated"


@router.patch("/users/{user_id}")
async def update_user(
    user_id: str,
    payload: UserUpdate,
    request: Request,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    user = await _find(db, user_id)
    changes = await _changes(payload, request, db, user, principal.token_id)
    if not changes:
        return _public(user)
    await db.users.update_one({"_id": user_id}, {"$set": changes})
    if changes.get("disabled_at"):
        await accounts.end_access(db, deps.get_system_db(), user_id, "disabled")
    diff = {k: v for k, v in changes.items() if k in ("role", "repo_ids", "disabled_at")}
    await record_audit(action=_action(changes), target_type="user", target_id=user_id, diff=diff)
    return _public({**user, **changes})


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: str, principal: Principal = Depends(require_api_auth), db=Depends(deps.get_db)
) -> Response:
    """Disable and erase name and address. The id stays, so the audit trail still adds up."""
    user = await _find(db, user_id)
    if await accounts.would_lock_out(db, user):
        raise HTTPException(status.HTTP_409_CONFLICT, "This is the last admin")
    erased: dict[str, Any] = {
        "email": None, "email_verified": False, "display_name": None, "repo_ids": [],
        "disabled_at": user.get("disabled_at") or datetime.now(UTC).isoformat(),
        "disabled_by": principal.token_id,
    }  # fmt: skip
    await db.users.update_one({"_id": user_id}, {"$set": erased})
    await accounts.end_access(db, deps.get_system_db(), user_id, "deleted")
    await record_audit(action="user.deleted", target_type="user", target_id=user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
