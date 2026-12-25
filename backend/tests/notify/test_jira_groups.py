"""An issue that does not exist yet must not swallow later findings of its package."""

from __future__ import annotations

import json

import pytest

from services.notify.config import update
from services.notify.jira import tickets
from tests.notify.fakes.jira import FakeJira
from tests.notify.jira_support import World, dep, jira
from tests.notify.support import needs_mongo, real_db

pytestmark = [pytest.mark.asyncio, needs_mongo]
CREATE_FAILS = ("POST", "issue", 500, {})


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


@pytest.fixture
def fake() -> FakeJira:
    return FakeJira()


async def _retry(world: World) -> None:
    for _ in range(3):
        await world.raw.ticket_links.update_many({}, {"$set": {"creating_at": 0}})
        await world.drain(later=1)


def _written(fake: FakeJira) -> str:
    return json.dumps([[i["fields"]["description"], i["comments"]] for i in fake.issues.values()])


async def test_an_advisory_that_arrives_while_the_create_is_failing_reaches_the_issue(fake):
    fake.fail.append(CREATE_FAILS)
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1)])
        await world.scan([dep(1), dep(2)])
        await _retry(world)
        (link,) = await world.links()
        assert len(fake.issues) == 1 and link["state"] == "open"
        assert sorted(m["finding_id"] for m in link["members"]) == ["s1-r1-f1", "s2-r1-f2"]
        assert "CVE-2026-0002" in _written(fake)
        await world.scan([dep(2)])
        assert not any("Not reported" in c for c in world.comments())


async def test_an_advisory_queued_before_any_link_exists_reaches_the_issue(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        world.drain, send = _nothing, world.drain
        await world.scan([dep(1)])
        await world.scan([dep(1), dep(2, "critical")])
        assert await world.links() == []
        await send()
        (link,) = await world.links()
        assert len(fake.issues) == 1 and len(link["members"]) == 2 and link["severity"] == "critical"
        assert "CVE-2026-0002" in _written(fake)


async def test_a_link_left_by_a_dead_delivery_does_not_absorb_later_advisories(fake):
    fake.fail.append(CREATE_FAILS)
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1)])
        await raw.notify_deliveries.update_many({}, {"$set": {"state": "dead"}})
        await raw.ticket_links.update_many({}, {"$set": {"creating_at": 0}})
        await world.scan([dep(1), dep(2)])
        assert len(fake.issues) == 1
        assert "CVE-2026-0001" in _written(fake) and "CVE-2026-0002" in _written(fake)


async def test_a_new_advisory_for_an_unlinked_issue_is_recorded_as_skipped(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1)])
        await raw.ticket_links.update_many({}, {"$set": {"state": "unlinked"}})
        await world.scan([dep(1), dep(2)])
        assert len(fake.issues) == 1 and world.comments() == []
        reasons = [r["skipped_reason"] for r in await world.rows() if r["state"] == "skipped"]
        assert reasons == ["unlinked"]


async def test_a_package_still_reported_is_never_called_not_reported(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1)])
        await world.scan([dep(2, "medium")])  # below the rule: never a member
        assert not any("Not reported" in c for c in world.comments())


async def test_still_detected_needs_a_finding_that_is_still_there(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        first = await raw.scans.find_one({"id": "s1"})
        await raw.ticket_links.update_many({}, {"$set": {"status_category": "done"}})
        (shown,) = (await tickets.tickets_for_scan(world.db, first))[0].values()
        assert shown[0]["still_detected"]
        await world.scan([])
        (shown,) = (await tickets.tickets_for_scan(world.db, first))[0].values()
        assert not shown[0]["still_detected"]


async def test_a_scan_pages_tickets_name_each_finding_once(fake, monkeypatch):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": n} for n in range(1, 6)])
        named = []
        real = tickets.keys_of
        monkeypatch.setattr(tickets, "keys_of", lambda f, k: named.append(f["id"]) or real(f, k))
        by_finding, _ = await tickets.tickets_for_scan(world.db, await raw.scans.find_one({"id": "s1"}))
        assert len(by_finding) == 5 and len(named) == 5


async def test_a_finding_held_for_review_gets_no_issue_on_its_own(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1, "triage_tier": "needs_review"}])
        assert fake.issues == {} and await world.rows() == []


async def test_moving_to_another_jira_stops_writing_to_the_old_issue_ids(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        made = await world.setup()
        await world.scan([{"n": 1}])
        same = jira().model_copy(update={"secret": None, "name": "renamed"})
        await update(world.db, made.id, same, outbound=world.out)
        assert (await world.links())[0]["state"] == "open"
        moved = jira()
        moved.config["api_base"] = "https://y.atlassian.net"
        await update(world.db, made.id, moved, outbound=world.out)
        (link,) = await world.links()
        assert link["state"] == "missing" and link["sync_error"] == "destination_moved"
        await world.scan([])
        assert world.comments() == []


async def _nothing(later: float = 0) -> None:
    return None
