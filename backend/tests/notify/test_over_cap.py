"""Findings that got no ticket because of the per-scan limit are counted in chat."""

from __future__ import annotations

import pytest

from services.notify import reconcile
from services.notify.models import Notification
from services.notify.senders import text
from tests.notify.fakes.jira import FakeJira
from tests.notify.jira_support import World
from tests.notify.support import add, needs_mongo, real_db, webhook

pytestmark = [pytest.mark.asyncio, needs_mongo]


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


async def _message(raw, scan_id: str) -> Notification:
    query = {"scan_id": scan_id, "op": "message"}
    (row,) = await raw.notify_deliveries.find(query).to_list(None)
    return Notification.model_validate(row["payload"])


async def test_the_digest_counts_findings_over_the_ticket_limit_even_after_a_crash(monkeypatch):
    async with real_db() as raw:
        world = World(raw, FakeJira())
        await world.setup(max_new_per_scan=1)
        await add(world.db, webhook(rules=[{"events": ["finding.new_high"]}]))

        async def crash(*args):
            raise RuntimeError("died after the tickets were queued")

        record = reconcile._record
        monkeypatch.setattr(reconcile, "_record", crash)
        first = await world.scan([{"n": 1}, {"n": 2}, {"n": 3}])
        assert (await _message(raw, first)).counts.over_ticket_cap == 2
        monkeypatch.setattr(reconcile, "_record", record)
        await raw.notify_deliveries.delete_many({"op": "message"})  # it died before this one
        await reconcile.run(raw)
        note = await _message(raw, first)
        assert note.counts.over_ticket_cap == 2
        assert "No ticket was opened for 2" in "\n".join(text.summary(note))


async def test_a_failure_to_plan_tickets_does_not_hold_back_the_message(monkeypatch):
    async with real_db() as raw:
        world = World(raw, FakeJira())
        await world.setup()
        await add(world.db, webhook(rules=[{"events": ["finding.new_high"]}]))

        async def broken(*args):
            raise RuntimeError("tickets cannot be planned")

        monkeypatch.setattr(reconcile, "plan_scan", broken)
        scan_id = await world.scan([{"n": 1}])
        assert (await _message(raw, scan_id)).counts.over_ticket_cap == 0
        assert "notified_at" not in await raw.scans.find_one({"id": scan_id})
