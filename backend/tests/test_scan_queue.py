"""Queued scans run once, survive a restart, and stop when cancelled."""

from __future__ import annotations

import asyncio
import os
import socket

import pytest

from services import scan_queue, scan_worker
from tests.api.memdb import MemDB

ME = scan_queue.worker_name()


def _scan(name, **extra):
    job = scan_queue.new_job(extra.pop("kind", "repository"), priority=extra.pop("priority", 0))
    job["attempts"] = extra.pop("attempts", 0)
    base = {
        "id": name,
        "repo_id": "r",
        "tenant_id": "t",
        "status": "queued",
        "started_at": "2026",
        "job": job,
    }
    return {**base, **extra}


async def _db(*scans):
    db = MemDB()
    db.scans.create_index = lambda *_a, **_k: asyncio.sleep(0)
    await db.scans.insert_many(list(scans))
    await db.repositories.insert_one({"id": "r", "tenant_id": "t", "scan_status": "scanning"})
    return db


async def _get(db, name="a"):
    return await db.scans.find_one({"id": name})


@pytest.mark.asyncio
async def test_a_scan_is_claimed_once_and_only_if_it_is_queued_work():
    db = await _db(_scan("a"), _scan("b", status="completed"), {"id": "dast", "status": "queued"})
    first = await scan_queue.claim(db, ME)
    assert (first["id"], first["status"], first["job"]["attempts"]) == ("a", "running", 1)
    assert await scan_queue.claim(db, ME) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("attempts", "status", "repository"), [(1, "queued", "scanning"), (2, "failed", "failed")]
)
async def test_scan_of_a_dead_worker_starts_again_but_not_forever(attempts, status, repository):
    db = await _db(_scan("a", status="running", attempts=attempts, lease={"worker": "other:1", "until": 0}))
    given_up = await scan_queue.requeue_abandoned(db, ME)
    assert [s["id"] for s in given_up] == (["a"] if status == "failed" else [])
    assert (await _get(db))["status"] == status
    assert (await db.repositories.find_one({"id": "r"}))["scan_status"] == repository


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("owner", "moved"),
    [
        (ME, 1),  # a restarted container has the same name and process id
        (f"{socket.gethostname()}:999999", 1),
        (f"{socket.gethostname()}:{os.getppid()}", 0),  # still alive
        ("another-machine:1", 0),
    ],
)
async def test_a_starting_worker_takes_over_from_dead_processes_of_its_machine(owner, moved):
    lease = {"worker": owner, "until": 9e12}
    db = await _db(_scan("a", status="running", attempts=1, lease=lease))
    await scan_queue.requeue_abandoned(db, ME, starting=True)
    assert ((await _get(db))["status"] == "queued") is bool(moved)


def _worker(db, monkeypatch, job):
    monkeypatch.setattr(scan_worker, "run_job", job)
    return scan_worker.ScanWorker(db, slots=2, renew_s=0.01, idle_s=0.01)


async def _until(condition):
    for _ in range(300):
        if await condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("did not happen")


@pytest.mark.asyncio
async def test_worker_runs_everything_and_survives_a_crashing_scan(monkeypatch):
    db, ran = await _db(_scan("a"), _scan("b"), _scan("c")), []

    async def job(raw, scan):
        ran.append(scan["id"])
        if scan["id"] == "a":
            raise RuntimeError("boom")
        await raw.scans.update_one({"id": scan["id"]}, {"$set": {"status": "completed"}})

    worker = _worker(db, monkeypatch, job)
    await worker.start()
    await _until(lambda: asyncio.sleep(0, len(ran) == 3))
    await worker.stop()
    assert sorted(ran) == ["a", "b", "c"]


@pytest.mark.asyncio
async def test_stopping_the_server_puts_the_scan_back(monkeypatch):
    db, started = await _db(_scan("a")), asyncio.Event()

    async def job(_raw, _scan):
        started.set()
        await asyncio.sleep(60)

    worker = _worker(db, monkeypatch, job)
    await worker.start()
    await asyncio.wait_for(started.wait(), 3)
    await worker.stop()
    scan = await _get(db)
    assert (scan["status"], scan["job"]["attempts"], scan["lease"]) == ("queued", 0, None)


@pytest.mark.asyncio
async def test_cancelling_stops_the_work(monkeypatch):
    db, started, stopped = await _db(_scan("a")), asyncio.Event(), asyncio.Event()

    async def job(_raw, _scan):
        started.set()
        try:
            await asyncio.sleep(60)
        finally:
            stopped.set()

    worker = _worker(db, monkeypatch, job)
    await worker.start()
    await asyncio.wait_for(started.wait(), 3)
    await db.scans.update_one({"id": "a"}, {"$set": {"status": "cancelled"}})
    await asyncio.wait_for(stopped.wait(), 3)
    await worker.stop()
    assert (await _get(db))["status"] == "cancelled"


@pytest.mark.parametrize(("value", "slots"), [(None, 2), ("0", 0), ("4", 4), ("-1", 0)])
def test_number_of_workers(monkeypatch, value, slots):
    monkeypatch.delenv("FORTKNOXX_SCAN_WORKERS", raising=False)
    if value is not None:
        monkeypatch.setenv("FORTKNOXX_SCAN_WORKERS", value)
    assert scan_worker.configured_workers() == slots


def test_a_wrong_number_of_workers_is_an_error(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SCAN_WORKERS", "many")
    with pytest.raises(OSError, match="must be a number"):
        scan_worker.configured_workers()


@pytest.mark.asyncio
async def test_a_worker_that_lost_the_scan_can_no_longer_write(monkeypatch):
    """Its lease ran out, another one took over: only that one's result may count."""
    from services.scan_pipeline import persist

    db = await _db(_scan("a"))
    slow = await scan_queue.claim(db, "slow:1")
    await db.scans.update_one({"id": "a"}, {"$set": {"lease.until": 0}})
    await scan_queue.requeue_abandoned(db, "fast:1")
    fast = await scan_queue.claim(db, "fast:1")
    monkeypatch.setattr(scan_queue, "_holder", type(scan_queue._holder)("test", default=None))

    scan_queue.hold(slow)
    for write in (
        scan_queue.write(db, "a", {"status": "normalizing"}),
        persist.mark_ended(db, "r", "a", "failed", "slow"),
    ):
        with pytest.raises(scan_queue.ScanTakenAway):
            await write
    assert (await _get(db))["status"] == "running"
    assert (await db.repositories.find_one({"id": "r"}))["scan_status"] == "scanning"

    scan_queue.hold(fast)
    await persist.mark_ended(db, "r", "a", "failed", "fast")
    assert (await _get(db))["error_message"] == "fast"


@pytest.mark.asyncio
async def test_a_cancelled_scan_stays_cancelled(monkeypatch):
    db = await _db(_scan("a"))
    monkeypatch.setattr(scan_queue, "_holder", type(scan_queue._holder)("test", default=None))
    scan_queue.hold(await scan_queue.claim(db, ME))
    await db.scans.update_one({"id": "a"}, {"$set": {"status": "cancelled"}})
    with pytest.raises(scan_queue.ScanTakenAway):
        await scan_queue.write(db, "a", {"status": "running"})
    assert (await _get(db))["status"] == "cancelled"


@pytest.mark.asyncio
async def test_reporting_after_the_result_is_not_interrupted():
    db = await _db(_scan("a"))
    scan = await scan_queue.claim(db, ME)
    await db.scans.update_one({"id": "a"}, {"$set": {"status": "completed", "lease": None}})
    assert await scan_queue.renew(db, scan, ME)


@pytest.mark.asyncio
async def test_pull_requests_go_first_but_not_for_ever():
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    old, new = (now - timedelta(hours=1)).isoformat(), now.isoformat()
    db = await _db(_scan("fresh", started_at=new), _scan("waited", started_at=old))
    assert (await scan_queue.claim(db, ME))["id"] == "waited"
