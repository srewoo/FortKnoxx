"""Unit 3: one delivery at a time through the worker, then the whole dispatcher."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from services.notify import lease, queue
from services.notify.config import secret_of
from services.notify.dispatcher import Dispatcher, Job
from services.notify.models import DestinationKind, SendResult
from services.notify.worker import LIMITS, Worker
from tests.notify.support import (
    add,
    needs_mongo,
    outbound,
    real_db,
    scoped,
    webhook,
)

pytestmark = [pytest.mark.asyncio, needs_mongo]


class _Post:
    """A minimal sender over the real guarded client."""

    def __init__(self, out):
        self.out, self.secrets = out, []

    async def send(self, delivery, destination, secret):
        self.secrets.append(secret)
        return await self.out.deliver("webhook", destination.config["url"], b"{}")


class _Fixed:
    def __init__(self, result=None, error=None, delay=0.0):
        self.result, self.error, self.delay, self.sent = result, error, delay, []

    async def send(self, delivery, destination, secret):
        await asyncio.sleep(self.delay)
        self.sent.append(delivery.id)
        if self.error:
            raise self.error
        return self.result or SendResult("delivered")


async def _queued(raw, n: int = 1, **extra):
    made = await add(scoped(raw), webhook(**extra))
    for i in range(n):
        new = queue.new_delivery(delivery_id=f"x{i}", destination_id=made.id, dedupe_key=f"k{i}",
                                 events=["scan.incomplete"], payload={})  # fmt: skip
        await queue.enqueue(scoped(raw), new)
    return made


async def _state(raw, delivery_id="x0"):
    return await raw.notify_deliveries.find_one({"id": delivery_id})


async def _destination(raw):
    return await raw.notify_destinations.find_one({})


def _worker(raw, sender, **kwargs):
    return Worker(raw, {DestinationKind.WEBHOOK: sender}, **kwargs)


async def test_two_failures_then_delivered_on_the_third(lasting_key):
    answers = [500, 500, 200]
    receiver = httpx.MockTransport(lambda request: httpx.Response(answers.pop(0)))
    async with real_db() as raw:
        await _queued(raw)
        sender = _Post(outbound(inner=receiver))
        worker = _worker(raw, sender)
        for _ in range(3):
            assert await worker.run_once(now=time.time() + 10**5)
        stored = await _state(raw)
        assert (stored["state"], stored["attempts"], answers) == ("delivered", 3, [])
        assert (await _destination(raw))["last_success_at"]
        assert sender.secrets[0] == secret_of(await _destination(raw)) == "made-up-signing-secret"


async def test_broken_destination_is_marked_and_everything_for_it_waits(lasting_key):
    async with real_db() as raw:
        await _queued(raw, 2)
        worker = _worker(raw, _Fixed(SendResult("broken", "http_401", 401)))
        assert await worker.run_once()
        assert not await worker.run_once()
        destination = await _destination(raw)
        assert destination["state"] == "broken" and destination["last_error"]["code"] == "http_401"
        rows = [await _state(raw, i) for i in ("x0", "x1")]
        assert [(r["state"], r["attempts"]) for r in rows] == [("pending", 0), ("pending", 0)]


async def test_a_crashing_or_hanging_sender_is_retried_and_its_message_not_logged(lasting_key, caplog):
    async with real_db() as raw:
        await _queued(raw)
        await _worker(raw, _Fixed(error=RuntimeError("url https://x/SECRETPART"))).run_once()
        stored = await _state(raw)
        assert (stored["state"], stored["last_error"]["code"]) == ("pending", "sender_error")
        assert "SECRETPART" not in caplog.text and "RuntimeError" in caplog.text
        await _worker(raw, _Fixed(delay=5), timeout_s=0.05).run_once(now=time.time() + 10**5)
        assert (await _state(raw))["last_error"]["code"] == "timeout"


async def test_no_sender_or_unreadable_secret_is_never_delivered(lasting_key):
    async with real_db() as raw:
        await _queued(raw)
        await Worker(raw, {}).run_once()
        stored = await _state(raw)
        assert (stored["state"], stored["last_error"]["code"]) == ("dead", "no_sender")
        await queue.retry(scoped(raw), "x0")
        await raw.notify_destinations.update_one({}, {"$set": {"secret": "fernet:garbage"}})
        sender = _Fixed()
        await _worker(raw, sender).run_once()
        assert not sender.sent and (await _destination(raw))["state"] == "broken"


async def test_a_partly_refused_mail_is_delivered_and_shown(lasting_key):
    async with real_db() as raw:
        await _queued(raw)
        await _worker(raw, _Fixed(SendResult("delivered", "recipients_refused:2"))).run_once()
        assert (await _state(raw))["state"] == "delivered"
        assert (await _destination(raw))["last_error"]["code"] == "recipients_refused:2"


async def test_over_the_hourly_cap_rows_wait_and_say_why(lasting_key, monkeypatch):
    monkeypatch.setitem(LIMITS, DestinationKind.WEBHOOK, (100.0, 1))
    async with real_db() as raw:
        await _queued(raw, 2)
        sender = _Fixed()
        worker = _worker(raw, sender)
        assert await worker.run_once() and await worker.run_once()
        waiting = await raw.notify_deliveries.find_one({"state": "pending"})
        assert len(sender.sent) == 1 and waiting["skipped_reason"] == "rate_cap" and waiting["attempts"] == 0
        assert waiting["next_attempt_at"] > time.time()


async def test_the_dispatcher_delivers_everything_once_and_only_one_leads(lasting_key, monkeypatch):
    monkeypatch.setitem(LIMITS, DestinationKind.WEBHOOK, (1000.0, 1000))
    ran = []

    async def job(raw):
        ran.append(1)

    async with real_db() as raw:
        await _queued(raw, 12)
        sender = _Fixed()
        pair = [Dispatcher(raw, worker=_worker(raw, sender), owner=name, jobs=[Job("j", 0.05, job)],
                           renew_s=0.05, idle_s=0.02) for name in ("a", "b")]  # fmt: skip
        try:
            for dispatcher in pair:
                await dispatcher.start()
            for _ in range(200):
                if await raw.notify_deliveries.count_documents({"state": "delivered"}) == 12:
                    break
                await asyncio.sleep(0.05)
            assert sorted(sender.sent) == sorted(f"x{i}" for i in range(12))
            assert [d.leading for d in pair].count(True) == 1 and ran
        finally:
            for dispatcher in pair:
                await dispatcher.stop()
        assert not await lease.worker_running(raw)


async def test_a_job_that_fails_is_logged_and_runs_again(lasting_key, caplog):
    calls = []

    async def job(raw):
        calls.append(1)
        raise RuntimeError("boom")

    async with real_db() as raw:
        dispatcher = Dispatcher(raw, worker=Worker(raw, {}), owner="a", jobs=[Job("flaky", 0.02, job)],
                                renew_s=0.05, idle_s=0.02)  # fmt: skip
        await dispatcher.start()
        for _ in range(200):  # a busy machine can take a while to hand out the first lease
            if len(calls) > 1:
                break
            await asyncio.sleep(0.05)
        await dispatcher.stop()
    assert len(calls) > 1 and "flaky" in caplog.text


async def test_with_the_feature_on_startup_creates_the_indexes_and_takes_the_lease(monkeypatch):
    from services.notify.dispatcher import start_dispatcher

    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")
    async with real_db() as raw:
        await raw.notify_deliveries.drop()
        dispatcher = await start_dispatcher(raw)
        try:
            for _ in range(100):
                if dispatcher.leading:
                    break
                await asyncio.sleep(0.02)
            assert dispatcher.leading and await lease.worker_running(raw)
            indexes = await raw.notify_deliveries.index_information()
            assert any(i.get("unique") and i["key"][1][0] == "destination_id" for i in indexes.values())
            assert any("expireAfterSeconds" in i for i in indexes.values())
        finally:
            await dispatcher.stop()


async def test_each_tenants_delivery_is_sent_to_that_tenants_destination(lasting_key):
    async with real_db() as raw:
        acme = scoped(raw, "acme")
        made = await add(acme, webhook())
        new = queue.new_delivery(
            delivery_id="t1", destination_id=made.id, dedupe_key="k", events=[], payload={}
        )
        await queue.enqueue(acme, new)
        sender = _Fixed()
        assert await _worker(raw, sender).run_once()
        assert sender.sent == ["t1"] and (await _state(raw, "t1"))["state"] == "delivered"
        assert (await _destination(raw))["last_success_at"]
