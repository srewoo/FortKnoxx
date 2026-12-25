"""Queueing issues: for a finished scan's new findings, or for a person who asked."""

from __future__ import annotations

import uuid
from typing import Any

from services.notify import queue
from services.notify.content import build, severity_of
from services.notify.jira import links, sightings
from services.notify.jira.groups import Subject, group_findings, member_of, rank
from services.notify.models import (
    Destination,
    DestinationKind,
    Detail,
    Event,
    EventName,
    Notification,
    Rule,
)
from services.notify.rules import rule_for

_REVIEWED = frozenset({"repository", "live", "agent"})


async def destinations(db: Any) -> list[Destination]:
    query = {"enabled": True, "kind": DestinationKind.JIRA.value}
    docs = await db.notify_destinations.find(query, {"_id": 0}).to_list(None)
    return [Destination.model_validate({**d, "has_secret": bool(d.get("secret"))}) for d in docs]


def covering(destination: Destination, repo_id: str) -> Rule | None:
    """The rule that sends this repository's findings to a project; muted rules don't."""
    rule = rule_for(destination, repo_id)
    return rule if rule and rule.jira and rule.events else None


def _note(rule: Rule, subject: Subject, group: list[dict[str, Any]]) -> Notification:
    detail = rule.detail or Detail.FULL
    event = Event(
        name=EventName.FINDING_NEW_HIGH, source=f"scan:{subject.scan['id']}", repo_id=subject.repo_id,
        repository=subject.repository, scan_id=subject.scan["id"], scan_kind=subject.kind, findings=group,
    )  # fmt: skip
    note = build([event], delivery_id="jira", detail=Detail.TITLES if detail is Detail.COUNTS else detail)
    if detail is Detail.COUNTS:
        bare = [line.model_copy(update={"title": "", "location": ""}) for line in note.findings]
        note = note.model_copy(update={"findings": bare})
    return note


def upsert_delivery(
    destination: Destination, rule: Rule, subject: Subject, group_key: str, group: list[dict[str, Any]],
    *, manual: bool = False,
) -> dict[str, Any]:  # fmt: skip
    delivery_id = str(uuid.uuid4())
    payload = {
        "manual": manual, "group_key": group_key, "members": [member_of(f, subject) for f in group],
        "note": _note(rule, subject, group).model_dump(mode="json"),
    }  # fmt: skip
    return queue.new_delivery(
        delivery_id=delivery_id, destination_id=destination.id, op="jira_upsert",
        # One manual request per group: asking again revives it instead of adding one.
        dedupe_key=f"ticket:{group_key}" if manual else f"ju:{group_key}:{subject.scan['id']}",
        events=[EventName.FINDING_NEW_HIGH.value], payload=payload, repo_id=subject.repo_id,
        scan_id=subject.scan["id"],
    )  # fmt: skip


async def _open_new(
    db: Any, destination: Destination, rule: Rule, subject: Subject, findings: list[dict[str, Any]]
) -> None:
    limit = rank(rule.min_severity)
    wanted = [f for f in findings if rank(severity_of(f)) <= limit]
    fresh = []
    for group_key, group in group_findings(wanted, rule.jira.group_by, subject.kind):  # type: ignore[union-attr]
        keys = [key for f in group for key in member_of(f, subject)["aliases"]]
        link = await links.find(db, destination.id, subject.repo_id, group_key, keys)
        if not link:
            fresh.append((group_key, group))
        elif link["state"] == "open":
            await sightings.add_members(db, link, subject.scan["id"], [member_of(f, subject) for f in group])
        else:  # no issue to add to: the upsert creates it, joins it, or records why not
            await queue.enqueue(db, upsert_delivery(destination, rule, subject, group_key, group))
    for number, (group_key, group) in enumerate(fresh):
        row = upsert_delivery(destination, rule, subject, group_key, group)
        if number >= rule.jira.max_new_per_scan:  # type: ignore[union-attr]
            row |= {**queue.ended("skipped"), "skipped_reason": "over_cap"}
        await queue.enqueue(db, row)


async def over_cap(db: Any, scan_id: str) -> int:
    """Read back, so a pass repeated after a crash counts the same."""
    query = {"scan_id": scan_id, "op": "jira_upsert", "skipped_reason": "over_cap"}
    rows = await db.notify_deliveries.find(query, {"_id": 0, "payload": 1}).to_list(None)
    return len({m["finding_id"] for row in rows for m in row["payload"]["members"]})


async def plan_scan(db: Any, scan: dict[str, Any], found: Any) -> None:
    """``found``: the scan's ``digest.Digest``. Safe to repeat for the same scan."""
    listening = [d for d in await destinations(db) if (d.enabled_at or "") <= str(scan.get("completed_at"))]
    if not listening:
        return
    repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0, "name": 1})
    subject = Subject(scan, scan["repo_id"], (repo or {}).get("name") or "", found.kind)
    new = [f for e in found.events if e.name is EventName.FINDING_NEW_HIGH for f in e.findings]
    for destination in listening:
        rule = covering(destination, subject.repo_id)
        if rule is None:
            continue
        await _open_new(db, destination, rule, subject, new)
        if found.default_branch and found.kind in _REVIEWED:
            await sightings.review(db, destination.id, subject, found.findings)
