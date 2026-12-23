"""Signed webhook registration and HMAC-SHA256 event dispatch."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)


def sign_payload(secret: str, body: bytes) -> str:
    """Return an `sha256=<hex>` HMAC signature for a webhook payload."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def dispatch_webhook_event(
    db: Any,
    event_type: str,
    payload: dict[str, Any],
    *,
    http_client: httpx.AsyncClient | None = None,
) -> int:
    """Send `event_type` to all active subscribed webhooks. Returns delivery count."""
    hooks = await db.webhooks.find({"status": "active"}, {"_id": 0}).to_list(200)
    matching = [h for h in hooks if event_type in (h.get("events") or [])]
    if not matching:
        return 0

    envelope = {
        "event": event_type,
        "timestamp": datetime.now(UTC).isoformat(),
        "data": payload,
    }
    body = json.dumps(envelope, default=str).encode("utf-8")

    delivered = 0
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0)
    try:
        for hook in matching:
            headers = {
                "Content-Type": "application/json",
                "X-FortKnoxx-Event": event_type,
            }
            if hook.get("secret"):
                headers["X-FortKnoxx-Signature-256"] = sign_payload(hook["secret"], body)
            try:
                # The name may point elsewhere than when it was saved.
                await asyncio.to_thread(
                    validate_target_url, hook["url"], allow_private=bool(hook.get("allow_private"))
                )
                resp = await client.post(hook["url"], content=body, headers=headers)
                resp.raise_for_status()
                delivered += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("Webhook delivery failed for %s: %s", hook.get("id"), exc)
    finally:
        if owns_client:
            await client.aclose()

    return delivered
