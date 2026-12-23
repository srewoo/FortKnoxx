"""Webhook subscription CRUD routes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api import deps
from services.target_guard import TargetGuardError, validate_target_url

router = APIRouter(tags=["webhooks"])


class CreateWebhookRequest(BaseModel):
    url: str
    events: list[str] = Field(default_factory=lambda: ["scan.completed", "scan.failed"])
    secret: str | None = None
    allow_private: bool = False


@router.post("/webhooks")
async def create_webhook(
    payload: CreateWebhookRequest,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        verified_url = validate_target_url(payload.url, allow_private=payload.allow_private)
    except TargetGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    hook_id = str(uuid.uuid4())
    doc = {
        "id": hook_id,
        "url": verified_url,
        "events": payload.events,
        "secret": payload.secret,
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
