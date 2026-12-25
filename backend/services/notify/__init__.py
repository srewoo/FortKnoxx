"""Tickets and notifications (ADR-031). Experimental: ``FORTKNOXX_EXPERIMENTAL=notifications``.

``emit`` is what other services call. ``emit_many`` is for the reconciler: it
raises, so a scan is not marked as handled when nothing was queued.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from db_client.tenant_scope import TenantDatabase
from engines.feature_tiers import experimental_enabled
from services.notify.models import Event, EventName

logger = logging.getLogger(__name__)

__all__ = ["FEATURE", "Event", "EventName", "emit", "emit_many", "enabled"]

FEATURE = "notifications"


def enabled() -> bool:
    return experimental_enabled(FEATURE)


async def emit_many(db: Any, events: Sequence[Event]) -> int:
    """Queue messages for ``events``; returns how many deliveries were new."""
    if not enabled():
        return 0
    if not isinstance(db, TenantDatabase):
        raise TypeError(
            "notify needs a tenant-scoped database, or it would match every tenant's destinations"
        )
    from services.notify.rules import enqueue_events

    return await enqueue_events(db, events)


async def emit(db: Any, event: Event) -> int | None:
    """Like ``emit_many`` for one event, but never breaks the caller's request.

    Returns None when the event could not be queued; that is logged with its source.
    """
    try:
        return await emit_many(db, [event])
    except TypeError:
        raise
    except Exception:
        logger.exception("Could not queue notification %s (%s)", event.source, event.name)
        return None
