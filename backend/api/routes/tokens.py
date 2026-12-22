"""Issue, list and revoke API tokens of the caller's tenant (admins only)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.models import UserRole
from auth.permissions import SCOPES
from services.audit_writer import record_audit
from services.tenancy import PUBLIC_TOKEN_FIELDS, TokenRequestError, build_token

router = APIRouter(tags=["tokens"])


class TokenCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    role: UserRole
    kind: Literal["api_token", "service", "mcp", "runner"] = "api_token"
    repo_ids: list[str] = Field(default_factory=list, max_length=500)
    scopes: list[str] = Field(default_factory=list, max_length=10)
    ttl_days: int = Field(default=90, ge=1, le=365)


def _public(doc: dict[str, Any]) -> dict[str, Any]:
    return {"id": doc["_id"], **{k: doc.get(k) for k in PUBLIC_TOKEN_FIELDS if k != "_id"}}


@router.get("/tokens")
async def list_tokens(db=Depends(deps.get_db)) -> dict[str, Any]:
    docs = await db.api_tokens.find({}, PUBLIC_TOKEN_FIELDS).sort("created_at", -1).to_list(500)
    return {"data": [_public(d) for d in docs]}


@router.post("/tokens", status_code=status.HTTP_201_CREATED)
async def create_token(
    payload: TokenCreateRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    unknown = sorted(set(payload.scopes) - SCOPES.keys())
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Unknown scopes: {unknown}")
    wanted = set(payload.repo_ids)
    if wanted:
        found = await db.repositories.find({"id": {"$in": sorted(wanted)}}, {"_id": 0, "id": 1}).to_list(
            len(wanted)
        )
        if {r["id"] for r in found} != wanted:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    try:
        secret, doc = build_token(
            tenant_id=principal.tenant_id,
            name=payload.name,
            role=payload.role,
            kind=payload.kind,
            repo_ids=payload.repo_ids,
            scopes=payload.scopes,
            ttl_days=payload.ttl_days,
            created_by=principal.token_id,
        )
    except TokenRequestError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    await db.api_tokens.insert_one(doc)
    await record_audit(
        action="token.created",
        target_type="api_token",
        target_id=doc["_id"],
        diff={"role": doc["role"], "kind": doc["kind"], "repo_ids": doc["repo_ids"]},
    )
    # The only time the secret is shown.
    return {**_public(doc), "token": secret}


@router.post("/tokens/{token_id}/revoke")
async def revoke_token(token_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    doc = await db.api_tokens.find_one({"_id": token_id}, PUBLIC_TOKEN_FIELDS)
    if not doc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Token not found")
    if not doc.get("revoked_at"):
        doc["revoked_at"] = datetime.now(UTC).isoformat()
        await db.api_tokens.update_one({"_id": token_id}, {"$set": {"revoked_at": doc["revoked_at"]}})
        await record_audit(action="token.revoked", target_type="api_token", target_id=token_id)
    return _public(doc)
