"""What a later scan says about findings that already have an issue: comments only.

The issue is never moved, closed or reopened, and a comment is made only when
something changed. Unknown changes nothing.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from services.notify.identity import keys_of
from services.notify.jira import links
from services.notify.jira.content import finding_text
from services.notify.jira.groups import Subject, group_key_of, member_of, rank, worst
from services.notify.models import FindingLine
from services.notify.presence import Observed, observe, presence

_LINKS_CAP = 5000
_LISTED = 10


def unlisted(members: Sequence[dict[str, Any]], listed: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The members that no entry of ``listed`` stands for."""
    known = {alias for member in listed for alias in member["aliases"]}
    return [m for m in members if not known.intersection(m["aliases"])]


async def tell_more(
    db: Any, link: dict[str, Any], scan_id: str, new: Sequence[dict[str, Any]], severity: str
) -> None:
    """A comment naming findings the issue's text does not."""
    if not new:
        return
    # Rule and severity only: the descriptions stay as the issue's detail setting left them.
    lines = [finding_text(FindingLine(severity=m["severity"], rule=m.get("rule", ""))) for m in new]
    head = f"Scan {scan_id} reported {len(new)} more finding(s) here. Highest severity: {severity}."
    # Named by what it lists, so two lists for one scan are two comments.
    named = hashlib.sha256("\x00".join(sorted(m["key"] for m in new)).encode()).hexdigest()[:12]
    blocks = [(False, head), (True, "\n".join(lines[:_LISTED]))]
    await links.comment_later(db, link, scan_id=scan_id, reason=f"members:{named}", blocks=blocks)


async def add_members(db: Any, link: dict[str, Any], scan_id: str, members: Sequence[dict[str, Any]]) -> None:
    """New findings that belong to an issue that exists (the same package)."""
    known = set(link["keys"])
    new = [m for m in members if not known.intersection(m["aliases"])]
    if not new or link["state"] != "open":
        return
    joined = [*link["members"], *new]
    severity = worst([m["severity"] for m in joined])
    await tell_more(db, link, scan_id, new, severity)
    keys = links.keys_of_members(joined, link["keys"])
    await links.change(db, link["id"], members=joined, keys=keys, severity=severity)
    link.update(members=joined, keys=keys, severity=severity)


def _updated(
    member: Mapping[str, Any], subject: Subject, seen: Observed, by_key: Mapping[str, dict]
) -> dict[str, Any]:
    state = presence(member, subject.scan, seen, default_branch=True)
    if state != "present":
        return {**member, "presence": state}
    now = member_of(next(by_key[a] for a in member["aliases"] if a in by_key), subject)
    aliases = list(dict.fromkeys([*member["aliases"], *now["aliases"]]))[-links.MAX_KEYS :]
    # What first reported it stays: absence is judged by the scanners and kind that saw it.
    kept = {k: member[k] for k in ("key", "scanners", "scan_kind")}
    return {**now, **kept, "aliases": aliases}


def _comments(
    link: dict[str, Any], members: list[dict[str, Any]], scan_id: str, *, still_reported: bool
) -> list[tuple[str, str]]:
    """(reason, text), from what changed. Also sets the link's flags."""
    states = {m["presence"] for m in members}
    present = [m["severity"] for m in members if m["presence"] == "present"]
    if not present:
        if still_reported or states != {"absent"} or link["absent_told"]:
            return []
        link["absent_told"] = True
        return [("absent", f"Not reported by scan {scan_id}. This does not show that it was fixed.")]
    link["absent_told"] = False
    out: list[tuple[str, str]] = []
    severity = worst(present)
    if "unknown" not in states and rank(severity) != rank(link["severity"]):
        out.append(("severity", f"Scan {scan_id} reports this at {severity} (it was {link['severity']})."))
        link["severity"] = severity
    if link["status_category"] != "done":
        link["done_told"] = False
    elif not link["done_told"]:
        link["done_told"] = True
        out.append(("done", f"FortKnoxx still detects this in scan {scan_id}, while the issue is done."))
    return out


async def _review_link(
    db: Any, link: dict[str, Any], subject: Subject, seen: Observed, by_key: Mapping[str, dict],
    packages: set[str],
) -> None:  # fmt: skip
    members = [_updated(m, subject, seen, by_key) for m in link["members"]]
    scan_id = subject.scan["id"]
    # Another advisory of the package may be there without being a member.
    still = link["group_key"] in packages
    for reason, text in _comments(link, members, scan_id, still_reported=still):
        await links.comment_later(db, link, scan_id=scan_id, reason=reason, blocks=[(False, text)])
    await links.change(
        db, link["id"], members=members, keys=links.keys_of_members(members, link["keys"]),
        severity=link["severity"], absent_told=link["absent_told"], done_told=link["done_told"],
    )  # fmt: skip


async def review(db: Any, destination_id: str, subject: Subject, findings: list[dict[str, Any]]) -> None:
    query = {"destination_id": destination_id, "repo_id": subject.repo_id, "state": "open"}
    found = await db.ticket_links.find(query, {"_id": 0}).to_list(_LINKS_CAP)
    if not found:
        return
    seen = observe(subject.scan, findings, subject.kind)
    by_key = {key: f for f in findings for key in keys_of(f, subject.kind)}
    packages = {group_key_of(f, "package", subject.kind) for f in findings}
    for link in found:
        await _review_link(db, link, subject, seen, by_key, packages)
