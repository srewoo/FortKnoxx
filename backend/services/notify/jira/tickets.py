"""A person asking for, seeing or removing the issue of a finding."""

from __future__ import annotations

from typing import Any

from engines.triage.evidence_gate import NEEDS_REVIEW
from services.audit_writer import record_audit
from services.finding_triage import is_gate_exempt
from services.notify import queue
from services.notify.identity import keys_of
from services.notify.jira import links, plan, sightings
from services.notify.jira.groups import Subject, group_findings, group_key_of, member_of
from services.notify.models import Destination, Rule
from services.notify.scan_facts import kind_of

_TICKETED = frozenset({"repository", "live", "agent"})
_FINDINGS_CAP = 20_000
_BUSY = ("pending", "sending")


class TicketRefused(ValueError):
    """The message says why and is safe to show."""

    def __init__(self, message: str, destinations: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.destinations = destinations or []


def view(link: dict[str, Any], names: dict[str, str]) -> dict[str, Any]:
    open_and_done = link["state"] == "open" and link.get("status_category") == "done"
    shown = ("destination_id", "issue_key", "url", "state", "status_name", "status_category",
             "resolution", "synced_at", "sync_error")  # fmt: skip
    return {
        "link_id": link["id"],
        "destination_name": names.get(link["destination_id"], ""),
        **{name: link.get(name) for name in shown},
        "still_detected": open_and_done and any(m["presence"] == "present" for m in link["members"]),
    }


async def covering(db: Any, repo_id: str) -> list[tuple[Destination, Rule]]:
    pairs = [(d, plan.covering(d, repo_id)) for d in await plan.destinations(db)]
    return [(destination, rule) for destination, rule in pairs if rule]


def choices(pairs: list[tuple[Destination, Rule]]) -> list[dict[str, str]]:
    return [{"id": d.id, "name": d.name, "project_key": r.jira.project_key} for d, r in pairs]  # type: ignore[union-attr]


async def _subject(db: Any, finding: dict[str, Any]) -> Subject:
    scan = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0})
    if not scan:
        raise TicketRefused("The scan that reported this finding is gone")
    kind = kind_of(scan)
    if kind not in _TICKETED:
        raise TicketRefused(f"Findings of {kind.replace('_', ' ')} scans get no ticket")
    repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0, "name": 1})
    return Subject(scan, scan["repo_id"], (repo or {}).get("name") or "", kind)


def _chosen(pairs: list[tuple[Destination, Rule]], destination_id: str | None) -> tuple[Destination, Rule]:
    if destination_id:
        pairs = [(d, r) for d, r in pairs if d.id == destination_id]
    if not pairs:
        raise TicketRefused("No Jira rule covers this repository")
    if len(pairs) > 1:
        raise TicketRefused("Choose which Jira destination to use", choices(pairs))
    return pairs[0]


async def _queue(db: Any, row: dict[str, Any]) -> str:
    """Asking again revives the earlier request: one waiting or sending is left alone."""
    query = {"destination_id": row["destination_id"], "dedupe_key": row["dedupe_key"]}
    earlier = await db.notify_deliveries.find_one(query, {"_id": 0, "id": 1, "state": 1})
    if not earlier:
        await queue.enqueue(db, row)
        earlier = await db.notify_deliveries.find_one(query, {"_id": 0, "id": 1, "state": 1})
    elif earlier["state"] not in _BUSY:
        again = {k: v for k, v in row.items() if k not in ("id", "created_at")}
        await db.notify_deliveries.update_one({"id": earlier["id"]}, {"$set": again})
    return earlier["id"]


async def request_ticket(db: Any, finding: dict[str, Any], destination_id: str | None) -> dict[str, Any]:
    """``{"link": ...}`` if there is an open issue already, else ``{"delivery_id": ...}``."""
    if is_gate_exempt(finding):
        raise TicketRefused("This finding is dismissed, accepted or resolved")
    subject = await _subject(db, finding)
    destination, rule = _chosen(await covering(db, subject.repo_id), destination_id)
    found = await db.vulnerabilities.find({"scan_id": subject.scan["id"]}, {"_id": 0}).to_list(_FINDINGS_CAP)
    # The one asked about, and its neighbours that are neither dismissed nor awaiting review.
    others = (f for f in found if f["id"] != finding["id"] and f.get("triage_tier") != NEEDS_REVIEW)
    open_ones = [finding, *(f for f in others if not is_gate_exempt(f))]
    group_by = rule.jira.group_by  # type: ignore[union-attr]
    wanted = group_key_of(finding, group_by, subject.kind)
    group_key, group = next(g for g in group_findings(open_ones, group_by, subject.kind) if g[0] == wanted)
    keys = [key for f in group for key in member_of(f, subject)["aliases"]]
    link = await links.find(db, destination.id, subject.repo_id, group_key, keys)
    if link and link["state"] == "open":
        await sightings.add_members(db, link, subject.scan["id"], [member_of(f, subject) for f in group])
        return {"link": view(link, {destination.id: destination.name})}
    row = plan.upsert_delivery(destination, rule, subject, group_key, group, manual=True)
    delivery_id = await _queue(db, row)
    await record_audit(action="notify.ticket.requested", target_type="finding", target_id=str(finding["id"]),
                       diff={"destination_id": destination.id})  # fmt: skip
    return {"delivery_id": delivery_id}


def _matches(link: dict[str, Any], finding: dict[str, Any], kind: str) -> bool:
    if set(keys_of(finding, kind)) & set(link.get("keys") or []):
        return True
    return link.get("group_key") == group_key_of(finding, "package", kind)


async def _queued(db: Any, repo_id: str, keyed: list[tuple[dict, tuple[str, ...]]]) -> list[str]:
    """Findings whose issue is asked for and not created yet."""
    query = {"repo_id": repo_id, "op": "jira_upsert", "state": {"$in": list(_BUSY)}}
    rows = await db.notify_deliveries.find(query, {"_id": 0, "payload": 1}).to_list(1000)
    waiting = {a for row in rows for m in row["payload"].get("members", []) for a in m["aliases"]}
    return [f["id"] for f, keys in keyed if waiting.intersection(keys)]


def _by_name(found: list[dict[str, Any]]) -> dict[str, list[int]]:
    """Name -> positions of the links it stands for: matched once, not finding by link."""
    index: dict[str, list[int]] = {}
    for position, link in enumerate(found):
        for name in {*(link.get("keys") or []), link.get("group_key")}:
            index.setdefault(name, []).append(position)
    return index


async def tickets_for_scan(db: Any, scan: dict[str, Any]) -> tuple[dict[str, list], list[str]]:
    """Finding id -> its issues, and the findings still waiting for one."""
    kind = kind_of(scan)
    if kind not in _TICKETED:
        return {}, []
    findings = await db.vulnerabilities.find({"scan_id": scan["id"]}, {"_id": 0}).to_list(_FINDINGS_CAP)
    query = {"repo_id": scan["repo_id"], "state": {"$ne": "unlinked"}}
    found = await db.ticket_links.find(query, {"_id": 0}).to_list(5000)
    destinations = await db.notify_destinations.find({}, {"_id": 0, "id": 1, "name": 1}).to_list(None)
    names = {d["id"]: d["name"] for d in destinations}
    keyed = [(f, keys_of(f, kind)) for f in findings]
    index, by_finding = _by_name(found), {}
    for finding, keys in keyed:
        names_of = {*keys, group_key_of(finding, "package", kind)}
        if hits := sorted({p for name in names_of for p in index.get(name, [])}):
            by_finding[finding["id"]] = [view(found[p], names) for p in hits]
    return by_finding, await _queued(db, scan["repo_id"], keyed)


async def unlink(db: Any, finding: dict[str, Any], link_id: str) -> bool:
    """A tombstone: the issue stays in Jira and is not created again on its own."""
    query = {"id": link_id, "repo_id": finding.get("repo_id"), "state": {"$ne": "unlinked"}}
    link = await db.ticket_links.find_one(query, {"_id": 0})
    scan = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0})
    if not link or not _matches(link, finding, kind_of(scan or {})):
        return False
    await links.change(db, link_id, state="unlinked")
    await record_audit(action="notify.ticket.unlinked", target_type="finding", target_id=str(finding["id"]),
                       diff={"issue_key": link.get("issue_key")})  # fmt: skip
    return True
