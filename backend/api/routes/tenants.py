"""Tenant administration: admins of the default (operator) tenant only."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from pymongo.errors import DuplicateKeyError

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.models import UserRole
from auth.principal import DEFAULT_TENANT
from services.audit_writer import record_audit
from services.tenancy import build_token

router = APIRouter(tags=["tenants"])


class TenantCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
    name: str = Field(min_length=1, max_length=100)


class TenantUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool


def _public(doc: dict[str, Any]) -> dict[str, Any]:
    return {"id": doc["_id"], **{k: doc.get(k) for k in ("name", "active", "created_at")}}


@router.get("/tenants")
async def list_tenants(db=Depends(deps.get_system_db)) -> dict[str, Any]:
    return {"data": [_public(d) for d in await db.tenants.find({}).sort("_id", 1).to_list(1000)]}


@router.post("/tenants", status_code=status.HTTP_201_CREATED)
async def create_tenant(
    payload: TenantCreateRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_system_db),
) -> dict[str, Any]:
    """Create a tenant and its first admin token (shown once)."""
    doc = {"_id": payload.id, "slug": payload.id, "name": payload.name, "active": True,
           "created_at": datetime.now(UTC).isoformat()}  # fmt: skip
    try:
        await db.tenants.insert_one(doc)
    except DuplicateKeyError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Tenant already exists") from exc
    secret, token = build_token(
        tenant_id=payload.id, name="first admin", role=UserRole.ADMIN, kind="api_token", repo_ids=[], scopes=[],
        ttl_days=90, created_by=principal.token_id,
    )  # fmt: skip
    await db.api_tokens.insert_one(token)
    await record_audit(action="tenant.created", target_type="tenant", target_id=payload.id)
    return {**_public(doc), "admin_token": secret}


@router.patch("/tenants/{tenant_id}")
async def update_tenant(
    tenant_id: str, payload: TenantUpdateRequest, db=Depends(deps.get_system_db)
) -> dict[str, Any]:
    if tenant_id == DEFAULT_TENANT:
        raise HTTPException(status.HTTP_409_CONFLICT, "The default tenant cannot be deactivated")
    result = await db.tenants.update_one({"_id": tenant_id}, {"$set": {"active": payload.active}})
    if not result.matched_count:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Tenant not found")
    await record_audit(
        action="tenant.updated", target_type="tenant", target_id=tenant_id, diff={"active": payload.active}
    )
    return _public(await db.tenants.find_one({"_id": tenant_id}))
