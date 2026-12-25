"""Which destination hears which event of a repository, and the queueing of it."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Sequence
from typing import Any

from engines.triage.evidence_gate import NEEDS_REVIEW
from services.notify import queue
from services.notify.content import build, count_findings, severity_of
from services.notify.models import Destination, DestinationKind, Detail, Event, EventName, Rule

logger = logging.getLogger(__name__)

_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def rule_for(destination: Destination, repo_id: str) -> Rule | None:
    """The repository's own rule, else the rule for all."""
    rules = {rule.repo_id: rule for rule in destination.rules}
    return rules.get(repo_id) or rules.get(None)


def _wanted(rule: Rule, event: Event) -> Event | None:
    """The event as this rule wants it, or None."""
    if event.name not in rule.events:
        return None
    if event.scan_kind == "pull_request" and not rule.include_pull_requests:
        return None
    if event.name is not EventName.FINDING_NEW_HIGH:
        return event
    limit = _RANK[rule.min_severity]
    findings = [
        f
        for f in event.findings
        if _RANK.get(severity_of(f), 4) <= limit and f.get("triage_tier") != NEEDS_REVIEW
    ]
    if not findings:
        return None
    # Counted before the cut: the message says how many it is not listing.
    counts = event.counts or count_findings(event.findings)
    return event.model_copy(update={"findings": findings, "counts": counts})


def _since_on(destination: Destination, events: list[Event]) -> list[Event]:
    """A destination is told only what happened since it was switched on."""
    since = destination.enabled_at or ""
    return [e for e in events if not e.occurred_at or e.occurred_at >= since]


async def _queue_for(db: Any, destination: Destination, events: list[Event]) -> int:
    rule = rule_for(destination, events[0].repo_id)
    events = _since_on(destination, events)
    wanted = [event for e in events if rule and (event := _wanted(rule, e))]
    if not wanted:
        return 0
    source = wanted[0].source
    if destination.kind is DestinationKind.WEBHOOK:  # a program reads these: one per event
        messages = [(f"{source}:{event.name}", [event]) for event in wanted]
    else:
        messages = [(source, wanted)]
    added = 0
    for key, group in messages:
        delivery_id = str(uuid.uuid4())
        note = build(group, delivery_id=delivery_id, detail=rule.detail or Detail.TITLES)  # type: ignore[union-attr]
        delivery = queue.new_delivery(
            delivery_id=delivery_id, destination_id=destination.id, dedupe_key=key,
            events=[str(name) for name in note.events], payload=note.model_dump(mode="json"),
            repo_id=group[0].repo_id, scan_id=group[0].scan_id,
        )  # fmt: skip
        added += await queue.enqueue(db, delivery)
    return added


async def _named(db: Any, events: list[Event]) -> list[Event]:
    """With the repository's name; nothing for a repository the tenant does not have."""
    repo = await db.repositories.find_one({"id": events[0].repo_id}, {"_id": 0, "name": 1})
    if not repo:
        logger.warning("Notification %s names a repository that does not exist", events[0].source)
        return []
    return [
        e if e.repository else e.model_copy(update={"repository": repo.get("name") or ""}) for e in events
    ]


async def enqueue_events(db: Any, events: Sequence[Event]) -> int:
    """Queue chat, mail and webhook messages. Jira destinations are handled by their own module."""
    query = {"enabled": True, "kind": {"$ne": DestinationKind.JIRA.value}}
    docs = await db.notify_destinations.find(query, {"_id": 0}).to_list(None)
    if not docs:
        return 0
    destinations = [Destination.model_validate(doc) for doc in docs]
    by_source: dict[str, list[Event]] = {}
    for event in events:
        by_source.setdefault(event.source, []).append(event)
    added = 0
    for group in by_source.values():
        if named := await _named(db, group):
            for destination in destinations:
                added += await _queue_for(db, destination, named)
    return added
