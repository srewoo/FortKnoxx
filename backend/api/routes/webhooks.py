"""Webhook subscription CRUD routes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from api import deps
from auth.permissions import allowed
from services.stored_secrets import CredentialStoreUnavailable, seal
from services.target_guard import TargetGuardError, validate_target_url
from services.webhooks import EVENTS

router = APIRouter(tags=["webhooks"])


class CreateWebhookRequest(BaseModel):
    url: str
    events: list[str] = Field(default_factory=lambda: ["scan.completed", "scan.failed"])
    secret: str | None = None
    allow_private: bool = False

    @field_validator("events")
    @classmethod
    def _known_events(cls, events: list[str]) -> list[str]:
        if unknown := sorted(set(events) - EVENTS):
            raise ValueError(f"Unknown events {unknown}; known: {sorted(EVENTS)}")
        return events


def _sealed(secret: str | None) -> str | None:
    try:
        return seal(secret)
    except CredentialStoreUnavailable as exc:
        raise HTTPException(
            status_code=409,
            detail="A signing secret can't be stored safely: set ENCRYPTION_MASTER_KEY and restart",
        ) from exc


@router.post("/webhooks")
async def create_webhook(
    payload: CreateWebhookRequest,
    request: Request,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    # Sending into the private network is an administrator's decision.
    principal = getattr(request.state, "principal", None)
    if payload.allow_private and not (principal and allowed(principal, "secrets:update")):
        raise HTTPException(status_code=403, detail="Only an administrator may allow a private address")
    try:
        verified_url = validate_target_url(
            payload.url, allow_private=payload.allow_private, allow_userinfo=True
        )
    except TargetGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    hook_id = str(uuid.uuid4())
    doc = {
        "id": hook_id,
        "url": verified_url,
        "events": payload.events,
        "secret": _sealed(payload.secret),
        "allow_private": payload.allow_private,
        "status": "active",
        "created_at": datetime.now(UTC).isoformat(),
    }
    await db.webhooks.insert_one(doc)
    return {
        "id": hook_id,
        "url": verified_url,
        "events": payload.events,
        "status": "active",
    }


@router.get("/webhooks")
async def list_webhooks(db=Depends(deps.get_db)) -> list[dict[str, Any]]:
    hooks = await db.webhooks.find({}, {"_id": 0, "secret": 0}).to_list(200)
    return hooks


@router.delete("/webhooks/{webhook_id}")
async def delete_webhook(webhook_id: str, db=Depends(deps.get_db)) -> dict[str, str]:
    res = await db.webhooks.delete_one({"id": webhook_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return {"message": "Webhook deleted"}
