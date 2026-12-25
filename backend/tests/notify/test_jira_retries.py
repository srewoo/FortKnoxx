"""Unit 7: trying again, after a failure, a person's unlink or a dead reconciler."""

from __future__ import annotations

import pytest

from services.notify import reconcile
from services.notify.jira import sync, tickets
from tests.notify.fakes.jira import FakeJira
from tests.notify.jira_support import World, dep
from tests.notify.support import needs_mongo, real_db

pytestmark = [pytest.mark.asyncio, needs_mongo]


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


@pytest.fixture
def fake() -> FakeJira:
    return FakeJira()


async def test_a_link_that_could_not_be_created_says_why(fake):
    fake.fail.append(("POST", "issue", 503, {}))
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        (link,) = await world.links()
        assert link["state"] == "creating" and link["sync_error"] == "http_503"


async def test_a_person_can_ask_again_after_unlinking_and_gets_the_same_issue(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1)])
        await raw.ticket_links.update_many({}, {"$set": {"state": "unlinked", "status_category": "done"}})
        await world.scan([dep(1), {**dep(2), "triage_tier": "needs_review"}, dep(3)])
        finding = await raw.vulnerabilities.find_one({"id": "s2-r1-f1"}, {"_id": 0})
        assert "delivery_id" in await tickets.request_ticket(world.db, finding, None)
        await world.drain()
        (link,) = await world.links()
        assert len(fake.issues) == 1 and link["state"] == "open" and link["issue_key"] == "SEC-1"
        assert link["status_category"] is None and link["sync_error"] is None
        assert {m["finding_id"] for m in link["members"]} == {"s2-r1-f1", "s2-r1-f3"}
        by_finding, queued = await tickets.tickets_for_scan(world.db, {"id": "s2", "repo_id": "r1"})
        assert by_finding["s2-r1-f1"][0]["issue_key"] == "SEC-1" and queued == []


async def test_a_reconciler_that_dies_after_queueing_repeats_no_issue_and_no_comment(fake, monkeypatch):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        real = reconcile._record

        async def die(*args, **kwargs):
            monkeypatch.setattr(reconcile, "_record", real)
            raise RuntimeError("killed")

        monkeypatch.setattr(reconcile, "_record", die)
        await world.scan([{"n": 1}])
        await reconcile.run(raw)
        await world.drain()
        assert len(fake.issues) == 1 and len(await world.rows()) == 1
        monkeypatch.setattr(reconcile, "_record", die)
        await world.scan([])
        await reconcile.run(raw)
        await world.drain()
        assert len(world.comments()) == 1


@pytest.mark.asyncio
@needs_mongo
async def test_status_is_read_by_issue_id_however_many_issues_the_project_holds(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")
    monkeypatch.setattr(sync, "_BATCH", 2)
    fake = FakeJira()
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": n} for n in range(1, 6)])
        for _ in range(30):  # other people's, or an older installation's
            fake.add_issue("SEC", ["fortknoxx"])
        fake.set_done()
        gone = sorted(i for i, issue in fake.issues.items() if issue["fields"]["labels"] != ["fortknoxx"])[0]
        del fake.issues[gone]
        fake.requests.clear()
        await sync.run(raw, outbound=world.out)
        links = await world.links()
        assert sorted(link["state"] for link in links) == ["missing", "open", "open", "open", "open"]
        assert all(link["status_category"] == "done" for link in links if link["state"] == "open")
        searched = [r["query"]["jql"] for r in fake.calls("GET", "search")]
        assert len(searched) == 3 and all("id in (" in jql for jql in searched)
