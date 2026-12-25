"""Unit 3: the delivery queue on a real MongoDB."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import pytest

from services import notify
from services.notify import config, lease, queue
from services.notify.cleanup import forget_repository
from services.notify.models import Event, EventName, SendResult
from tests.notify.support import (
    add,
    needs_mongo,
    outbound,
    real_db,
    repo,
    scoped,
    slack,
    webhook,
)

pytestmark = [pytest.mark.asyncio, needs_mongo]


@pytest.fixture(autouse=True)
def switched_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


def _event(name=EventName.SCAN_INCOMPLETE, source="scan:s1", **extra):
    return Event(name=name, source=source, repo_id="r1", scan_id="s1", status="partial", **extra)


def _new(n: int = 1, destination: str = "d1", **extra):
    fields = {
        "destination_id": destination,
        "dedupe_key": f"k{n}",
        "events": [],
        "payload": {},
        "repo_id": "r1",
    }
    return queue.new_delivery(delivery_id=f"id-{destination}-{n}", **{**fields, **extra})


async def test_the_same_key_is_queued_once_per_destination_and_tenant():
    async with real_db() as raw:
        db = scoped(raw)
        assert await queue.enqueue(db, _new()) is True
        assert await queue.enqueue(db, {**_new(), "id": "again"}) is False
        assert await queue.enqueue(db, _new(destination="d2")) is True
        assert await queue.enqueue(scoped(raw, "globex"), {**_new(), "id": "other"}) is True
        assert await raw.notify_deliveries.count_documents({}) == 3


async def test_many_slots_never_claim_the_same_delivery_and_busy_destinations_wait():
    async with real_db() as raw:
        for n in range(20):
            await queue.enqueue(scoped(raw), _new(n))
        claimed = await asyncio.gather(*(queue.claim(raw) for _ in range(30)))
        ids = [d.id for d in claimed if d]
        assert len(ids) == len(set(ids)) == 20 and all(d.attempts == 1 for d in claimed if d)
        await queue.enqueue(scoped(raw), _new(99))
        assert await queue.claim(raw, exclude={"d1"}) is None


async def test_retry_backs_off_six_times_honours_retry_after_then_dies():
    async with real_db() as raw:
        await queue.enqueue(scoped(raw), _new())
        now, waits = time.time(), []
        for _ in range(len(queue.BACKOFF_S) + 1):
            delivery = await queue.claim(raw, now=now + 10**6)
            state = await queue.settle(raw, delivery, SendResult("retry", "http_503", 503), now=now)
            stored = await raw.notify_deliveries.find_one({"id": delivery.id})
            waits.append(stored["next_attempt_at"] - now)
        assert state == "dead" and stored["attempts"] == 7
        for wait, base in zip(waits[:-1], queue.BACKOFF_S, strict=True):
            assert base <= wait <= base * 1.2
        assert stored["last_error"] == {"code": "http_503", "http_status": 503}
        assert stored["expire_at"].replace(tzinfo=UTC) > datetime.now(UTC)

        await queue.enqueue(scoped(raw), _new(2))
        delivery = await queue.claim(raw, now=now + 10**6)
        await queue.settle(raw, delivery, SendResult("retry", retry_after_s=900), now=now)
        assert (await raw.notify_deliveries.find_one({"id": delivery.id}))["next_attempt_at"] - now >= 900


async def test_a_lost_lease_is_recovered_and_the_late_worker_is_ignored():
    async with real_db() as raw:
        await queue.enqueue(scoped(raw), _new())
        stalled = await queue.claim(raw)
        assert await queue.recover_expired(raw) == 0
        assert await queue.recover_expired(raw, now=time.time() + queue.LEASE_S + 1) == 1
        second = await queue.claim(raw)
        assert second.id == stalled.id and second.attempts == 2
        assert await queue.settle(raw, stalled, SendResult("dead", "late")) is None
        assert await queue.settle(raw, second, SendResult("delivered")) == "delivered"


async def test_a_delivery_that_keeps_losing_its_lease_dies():
    async with real_db() as raw:
        await queue.enqueue(scoped(raw), _new())
        for _ in range(queue.MAX_LOST_LEASES):
            assert await queue.claim(raw, now=time.time() + 10**6)
            await queue.recover_expired(raw, now=time.time() + 10**7)
        stored = await raw.notify_deliveries.find_one({})
        assert (stored["state"], stored["last_error"]["code"]) == ("dead", "lease_expired")


async def test_held_deliveries_of_a_broken_destination_expire_after_a_week(lasting_key):
    async with real_db() as raw:
        made = await add(scoped(raw), webhook())
        await queue.enqueue(scoped(raw), _new(destination=made.id))
        await raw.notify_destinations.update_one({}, {"$set": {"state": "broken"}})
        assert await queue.held_destinations(raw) == {made.id}
        assert await queue.expire_held(raw) == 0
        await raw.notify_deliveries.update_one({}, {"$set": {"created_at": "2000-01-01T00:00:00+00:00"}})
        assert await queue.expire_held(raw) == 1
        stored = await raw.notify_deliveries.find_one({})
        assert (stored["state"], stored["last_error"]["code"]) == ("dead", "expired_while_broken")


async def test_a_person_can_retry_a_dead_delivery_of_their_tenant_only():
    async with real_db() as raw:
        await queue.enqueue(scoped(raw), _new())
        await queue.settle(raw, await queue.claim(raw), SendResult("dead", "http_400", 400))
        assert not await queue.retry(scoped(raw, "globex"), "id-d1-1")
        assert await queue.retry(scoped(raw), "id-d1-1")
        assert (await queue.claim(raw)).attempts == 1


async def test_only_one_dispatcher_leads_and_another_takes_over():
    async with real_db() as raw:
        now = time.time()
        both = await asyncio.gather(lease.acquire(raw, "a", now=now), lease.acquire(raw, "b", now=now))
        assert sorted(both) == [False, True]
        leader, other = ("a", "b") if both[0] else ("b", "a")
        first_install = await lease.install_id(raw)
        assert await lease.acquire(raw, leader, now=now + 30)
        assert not await lease.acquire(raw, other, now=now + 60)
        assert await lease.worker_running(raw, now=now + 60)
        assert not await lease.worker_running(raw, now=now + 91)
        assert await lease.acquire(raw, other, now=now + 91)
        assert await lease.install_id(raw) == first_install and len(first_install) >= 16
        await lease.release(raw, other)
        assert await lease.acquire(raw, leader, now=now + 92)


async def test_a_digest_for_chat_and_one_delivery_per_event_for_webhooks(lasting_key):
    async with real_db() as raw:
        db = scoped(raw)
        await repo(raw)
        chat, hook = await add(db, slack()), await add(db, webhook())
        finding = {"id": "f", "severity": "high", "title": "SQLi", "file_path": "a.py"}
        events = [_event(), _event(EventName.FINDING_NEW_HIGH, findings=[finding])]
        assert await notify.emit_many(db, events) == 3
        assert await notify.emit_many(db, events) == 0  # a replay adds nothing
        rows = await raw.notify_deliveries.find({}).to_list(None)
        digest = [r for r in rows if r["destination_id"] == chat.id]
        assert len(digest) == 1 and digest[0]["events"] == ["scan.incomplete", "finding.new_high"]
        assert digest[0]["payload"]["repository"] == "name-r1"
        assert digest[0]["payload"]["delivery_id"] == digest[0]["id"]
        assert sorted(r["events"] for r in rows if r["destination_id"] == hook.id) == [
            ["finding.new_high"], ["scan.incomplete"]]  # fmt: skip


async def test_rules_decide_who_hears_what(lasting_key):
    async with real_db() as raw:
        db = scoped(raw)
        await repo(raw)
        await repo(raw, "r2")
        muted = [{"events": ["scan.incomplete"]}, {"repo_id": "r1", "events": []}]
        critical = [{"events": ["finding.new_high"], "min_severity": "critical"}]
        await add(db, slack(rules=muted))
        await add(db, webhook(rules=critical))
        high = {"id": "f", "severity": "high", "title": "t"}
        events = [_event(), _event(EventName.FINDING_NEW_HIGH, findings=[high])]
        assert await notify.emit_many(db, events) == 0  # muted repository, and nothing critical
        other = [e.model_copy(update={"repo_id": "r2", "source": "scan:s2"}) for e in events]
        assert await notify.emit_many(db, other) == 1
        pr = _event(source="scan:pr", scan_kind="pull_request").model_copy(update={"repo_id": "r2"})
        assert await notify.emit_many(db, [pr]) == 0  # pull requests are opt-in


async def test_nothing_is_queued_for_disabled_other_tenant_or_unknown_repository(lasting_key):
    async with real_db() as raw:
        await repo(raw)
        await add(scoped(raw), slack(enabled=False))
        await add(scoped(raw, "globex"), slack())
        assert await notify.emit(scoped(raw), _event()) == 0
        assert await notify.emit(scoped(raw, "globex"), _event()) == 0  # r1 is not globex's
        assert await raw.notify_deliveries.count_documents({}) == 0


async def test_deleting_a_repository_removes_its_rows_and_rules(lasting_key):
    async with real_db() as raw:
        db = scoped(raw)
        await repo(raw)
        await add(db, slack(rules=[{"events": []}, {"repo_id": "r1", "events": []}]))
        await queue.enqueue(db, _new())
        for name in ("notify_seen", "ticket_links"):
            await db[name].insert_one({"repo_id": "r1", "destination_id": "d", "group_key": "g", "key": "k"})
        await forget_repository(db, "r1")
        for name in ("notify_deliveries", "notify_seen", "ticket_links"):
            assert await raw[name].count_documents({}) == 0, name
        assert [r["repo_id"] for r in (await raw.notify_destinations.find_one({}))["rules"]] == [None]


async def test_deleting_a_destination_skips_what_was_waiting(lasting_key):
    from services.notify import config

    async with real_db() as raw:
        db = scoped(raw)
        made = await add(db, webhook())
        await queue.enqueue(db, _new(destination=made.id))
        assert await config.delete(db, made.id)
        stored = await raw.notify_deliveries.find_one({})
        assert (stored["state"], stored["skipped_reason"]) == ("skipped", "destination_deleted")


async def test_counts_include_what_a_rule_does_not_list_and_held_findings_are_not_listed(lasting_key):
    async with real_db() as raw:
        db = scoped(raw)
        await repo(raw)
        await add(db, slack(rules=[{"events": ["finding.new_high"], "min_severity": "critical"}]))
        critical = {"id": "c", "severity": "critical", "title": "shown"}
        high = {"id": "h", "severity": "high", "title": "below the rule"}
        held = {"id": "n", "severity": "critical", "title": "waits", "triage_tier": "needs_review"}
        event = _event(EventName.FINDING_NEW_HIGH, findings=[critical, high, held])
        assert await notify.emit_many(db, [event]) == 1
        payload = (await raw.notify_deliveries.find_one({}))["payload"]
        assert [f["title"] for f in payload["findings"]] == ["shown"] and payload["more_count"] == 0
        counts = payload["counts"]
        assert (counts["critical"], counts["high"], counts["held_for_review"]) == (1, 1, 1)


async def test_a_retry_left_by_a_switched_off_destination_is_never_sent_later(lasting_key):
    async with real_db() as raw:
        db = scoped(raw)
        made = await add(db, webhook())
        await queue.enqueue(db, _new(destination=made.id))
        claimed = await queue.claim(raw)
        await config.update(db, made.id, webhook(enabled=False), outbound=outbound())
        await queue.settle(raw, claimed, SendResult("retry", "http_500", 500))
        await config.update(db, made.id, webhook(), outbound=outbound())
        assert await queue.claim(raw, now=time.time() + 10**6) is None
        stored = await raw.notify_deliveries.find_one({})
        assert (stored["state"], stored["skipped_reason"]) == ("skipped", "destination_disabled")


async def test_the_cleanup_ends_what_waits_on_a_switched_off_destination(lasting_key):
    async with real_db() as raw:
        made = await add(scoped(raw), webhook(enabled=False))
        await queue.enqueue(scoped(raw), _new(destination=made.id))
        await queue.expire_held(raw)
        stored = await raw.notify_deliveries.find_one({})
        assert (stored["state"], stored["skipped_reason"]) == ("skipped", "destination_disabled")
