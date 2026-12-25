"""Signed webhook registration and HMAC-SHA256 event dispatch."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from services.notify.outbound import Outbound, Unresolved, UnsafeDestination
from services.stored_secrets import UnreadableSecretError, unseal
from services.target_guard import TargetGuardError, validate_target_url

logger = logging.getLogger(__name__)

EVENTS = frozenset({"scan.completed", "scan.failed"})


class DeliveryRefused(RuntimeError):
    """The receiver answered, but did not accept the event."""


# Errors whose text is ours and holds no URL.
_OURS = (DeliveryRefused, UnsafeDestination, Unresolved, UnreadableSecretError, TargetGuardError)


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
    outbound: Outbound | None = None,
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
    for hook in matching:
        try:
            await _send(hook, event_type, body, http_client, outbound or Outbound())
            delivered += 1
        except Exception as exc:  # noqa: BLE001
            # The type only: exception texts from httpx quote the URL, which can hold a token.
            reason = str(exc) if isinstance(exc, _OURS) else type(exc).__name__
            logger.warning("Webhook delivery failed for %s: %s", hook.get("id"), reason)
    return delivered


async def _send(
    hook: dict[str, Any], event_type: str, body: bytes, client: httpx.AsyncClient | None, outbound: Outbound
) -> None:
    """Raises unless the receiver accepted the event."""
    headers = {"Content-Type": "application/json", "X-FortKnoxx-Event": event_type}
    # An unreadable secret raises: a signed hook is never sent unsigned.
    if secret := unseal(hook.get("secret")):
        headers["X-FortKnoxx-Signature-256"] = sign_payload(secret, body)
    allow_private = bool(hook.get("allow_private"))
    # The name may point elsewhere than when it was saved.
    await asyncio.to_thread(
        validate_target_url, hook["url"], allow_private=allow_private, allow_userinfo=True
    )
    if client is not None:
        (await client.post(hook["url"], content=body, headers=headers)).raise_for_status()
        return
    url = httpx.URL(hook["url"])
    if url.userinfo:
        # The guarded client refuses credentials in a URL, so they travel as the header they stand for.
        token = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
        url = url.copy_with(userinfo=None)
    response = await outbound.request(
        "POST", str(url), content=body, headers=headers, allow_private=allow_private
    )
    if not 200 <= response.status < 300:
        raise DeliveryRefused(f"the receiver answered HTTP {response.status}")
