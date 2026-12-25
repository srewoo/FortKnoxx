"""Sends Jira deliveries: one issue per group however often it is tried (ADR-031).

A link is written as ``creating`` before Jira is asked. A lost answer is then
found again by the label, and only an issue this account created is taken over.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from services.finding_triage import is_gate_exempt
from services.notify import lease, queue
from services.notify.jira import client_for, content, links, sightings
from services.notify.jira.client import JiraClient, JiraError
from services.notify.jira.groups import worst
from services.notify.models import Delivery, Destination, JiraRule, Notification, SendResult
from services.notify.outbound import Outbound
from services.notify.rules import rule_for

logger = logging.getLogger(__name__)

# Cloud search is not read-after-write: asked sooner, it may not show what was just created.
SEARCH_LAG_S = 60
# With these answers Jira created nothing.
_NOTHING_CREATED = frozenset({400, 401, 403, 404, 413, 422, 429})
_DONE = SendResult("delivered")


def _skipped(reason: str) -> SendResult:
    return SendResult("skipped", reason)


@dataclass
class _Upsert:
    raw: Any
    db: Any
    client: JiraClient
    destination: Destination
    delivery: Delivery
    rule: JiraRule

    async def _members(self) -> list[dict[str, Any]] | SendResult:
        """Without those dismissed or accepted since they were queued."""
        members = self.delivery.payload["members"]
        query = {"id": {"$in": [m["finding_id"] for m in members]}, "repo_id": self.delivery.repo_id}
        found = await self.db.vulnerabilities.find(query, {"_id": 0}).to_list(None)
        if not found:
            return _skipped("finding_gone")
        open_ids = {f["id"] for f in found if not is_gate_exempt(f)}
        kept = [m for m in members if m["finding_id"] in open_ids]
        return kept or _skipped("dismissed")

    async def _joined(
        self, earlier: list[dict[str, Any]], members: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Those another delivery put on the link, unless dismissed since, then these."""
        query = {"id": {"$in": [m["finding_id"] for m in earlier]}, "repo_id": self.delivery.repo_id}
        found = await self.db.vulnerabilities.find(query, {"_id": 0}).to_list(None)
        dismissed = {f["id"] for f in found if is_gate_exempt(f)}
        kept = [m for m in earlier if m["finding_id"] not in dismissed]
        return [*kept, *sightings.unlisted(members, kept)]

    async def _claim(self, members: list[dict[str, Any]]) -> tuple[dict[str, Any], bool] | SendResult:
        """The link to create the issue for, and whether nothing was tried for it yet."""
        payload, repo_id = self.delivery.payload, str(self.delivery.repo_id)
        keys = links.keys_of_members(members)
        link = await links.find(self.db, self.destination.id, repo_id, payload["group_key"], keys)
        if link is None:
            link = links.new_link(
                destination_id=self.destination.id, repo_id=repo_id, group_key=payload["group_key"],
                project_key=self.rule.project_key, members=members,
                severity=worst([m["severity"] for m in members]),
            )  # fmt: skip
            return (link, True) if await links.insert(self.db, link) else SendResult("retry", "link_taken")
        if link["state"] == "open":
            await sightings.add_members(self.db, link, str(self.delivery.scan_id), members)
            return _DONE
        if link["state"] != "creating":  # unlinked or missing: only a person brings it back
            if not payload["manual"]:
                return _skipped("unlinked" if link["state"] == "unlinked" else "issue_missing")
        elif (age := time.time() - link["creating_at"]) < SEARCH_LAG_S:
            return SendResult("retry", "search_delay", retry_after_s=SEARCH_LAG_S - age)
        else:
            members = await self._joined(link["members"], members)
        fields = {
            "state": "creating", "creating_at": time.time(), "project_key": self.rule.project_key,
            "members": members, "keys": links.keys_of_members(members, link["keys"]),
            "severity": worst([m["severity"] for m in members]), "issue_id": None, "issue_key": None,
            "url": None, "status_name": None, "status_category": None, "resolution": None,
            "synced_at": None, "sync_error": None, "absent_told": False, "done_told": False,
        }  # fmt: skip
        await links.change(self.db, link["id"], **fields)
        return {**link, **fields}, False

    async def _adopt(self, label: str) -> tuple[str, str] | None:
        jql = f'project = "{self.rule.project_key}" AND labels = "{label}"'
        hits = await self.client.search(jql, "creator")
        if not hits:
            return None
        me = await self.client.myself()
        ours = (h for h in hits if self.client.user_id(h["fields"].get("creator")) == me)
        found = next(ours, None)
        return self.client.issue_ref(found) if found else None

    async def _create(self, label: str) -> tuple[str, str]:
        note = Notification.model_validate(self.delivery.payload["note"])
        fields = {
            **self.rule.extra_fields,
            "project": {"key": self.rule.project_key},
            "issuetype": {"name": self.rule.issue_type},
            "summary": content.summary(note),
            "description": self.client.rich(content.description(note)),
            "labels": list(dict.fromkeys(["fortknoxx", label, *self.rule.labels])),
        }
        return await self.client.create(fields)

    async def run(self) -> SendResult:
        members = await self._members()
        if isinstance(members, SendResult):
            return members
        claimed = await self._claim(members)
        if isinstance(claimed, SendResult):
            return claimed
        link, untouched = claimed
        label = links.issue_label(
            await lease.install_id(self.raw), self.delivery.tenant_id, self.destination.id,
            link["repo_id"], link["group_key"],
        )  # fmt: skip
        creating = False
        try:
            found = await self._adopt(label)
            if found is None:
                creating = True
                # Stored first: an issue found again later has this text, whoever finds it.
                link["described"] = self.delivery.payload["members"]
                await links.change(self.db, link["id"], described=link["described"])
                found = await self._create(label)
        except JiraError as exc:
            if untouched and (not creating or exc.result.http_status in _NOTHING_CREATED):
                await self.db.ticket_links.delete_one({"id": link["id"]})
            else:  # shown beside the finding: a link stuck in "creating" must say why
                await links.change(self.db, link["id"], sync_error=exc.result.code)
            raise
        await self._opened(link, found)
        return _DONE

    async def _opened(self, link: dict[str, Any], found: tuple[str, str]) -> None:
        issue_id, key = found
        url = f"{self.destination.config['browse_url'].rstrip('/')}/browse/{key}"
        await links.change(
            self.db, link["id"], state="open", issue_id=issue_id, issue_key=key, url=url,
            sync_error=None,  # status stays unknown until it has been read
        )  # fmt: skip
        extra = sightings.unlisted(link["members"], link.get("described") or [])
        await sightings.tell_more(self.db, link, str(self.delivery.scan_id), extra, link["severity"])


class JiraSender:
    def __init__(self, raw: Any, outbound: Outbound) -> None:
        self.raw, self.outbound = raw, outbound

    async def _comment(self, db: Any, client: JiraClient, delivery: Delivery) -> SendResult:
        link = await db.ticket_links.find_one({"id": delivery.payload["link_id"]}, {"_id": 0})
        if not link or link["state"] != "open":
            return _skipped("link_closed")
        try:
            await client.comment(link["issue_id"], [(bool(u), str(t)) for u, t in delivery.payload["blocks"]])
        except JiraError as exc:
            if exc.result.http_status != 404:
                raise
            await links.change(db, link["id"], state="missing")
            return _skipped("issue_missing")
        return _DONE

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult:
        if not secret:
            return SendResult("broken", "no_secret")
        db = queue.tenant_database(self.raw, delivery.tenant_id)
        client = client_for(destination.config, secret, self.outbound)
        try:
            if delivery.op == "jira_comment":
                return await self._comment(db, client, delivery)
            rule = rule_for(destination, str(delivery.repo_id))
            if rule is None or rule.jira is None:
                return _skipped("rule_removed")
            return await _Upsert(self.raw, db, client, destination, delivery, rule.jira).run()
        except JiraError as exc:
            return exc.result
