"""What goes when a repository is deleted. Issues already created in Jira stay."""

from __future__ import annotations

from typing import Any


async def forget_repository(db: Any, repo_id: str) -> None:
    """Runs with the feature off too: rows from before it was switched off must not stay."""
    for collection in (db.notify_deliveries, db.notify_seen, db.ticket_links):
        await collection.delete_many({"repo_id": repo_id})
    for destination in await db.notify_destinations.find({}).to_list(None):
        rules = destination.get("rules") or []
        kept = [rule for rule in rules if rule.get("repo_id") != repo_id]
        if len(kept) != len(rules):
            await db.notify_destinations.update_one({"id": destination["id"]}, {"$set": {"rules": kept}})
