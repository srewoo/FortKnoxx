"""The queue on a real MongoDB: what the in-memory stand-in can't show.

Runs when ``FORTKNOXX_TEST_MONGO_URL`` is set (CI does), in a database of its own.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime

import pytest
from motor.motor_asyncio import AsyncIOMotorClient

from services import scan_jobs, scan_queue, scan_worker
from services.pull_requests.enqueue import enqueue_pull_request
from services.pull_requests.scan import known_findings

URL = os.environ.get("FORTKNOXX_TEST_MONGO_URL")
pytestmark = pytest.mark.skipif(not URL, reason="FORTKNOXX_TEST_MONGO_URL is not set")


def _with_db(test):
    """Each test gets its own database and event loop."""

    def run():
        async def main():
            client = AsyncIOMotorClient(URL, serverSelectionTimeoutMS=5000)
            name = f"fortknoxx_test_{uuid.uuid4().hex[:12]}"
            try:
                await scan_queue.ensure_indexes(client[name])
                await test(client[name])
            finally:
                await client.drop_database(name)
                client.close()

        asyncio.run(main())

    run.__name__, run.__doc__ = test.__name__, test.__doc__
    return run


def _scan(name, **extra):
    base = {"id": name, "repo_id": "r", "tenant_id": "default", "status": "queued", "started_at": "2999"}
    return {**base, "job": scan_queue.new_job("repository"), **extra}


@_with_db
async def test_many_workers_never_get_the_same_scan(db):
    await db.scans.insert_many([_scan(str(n)) for n in range(40)])
    claimed = await asyncio.gather(*(scan_queue.claim(db, f"w:{n}") for n in range(60)))
    got = [scan["id"] for scan in claimed if scan]
    assert len(got) == len(set(got)) == 40


@_with_db
async def test_order(db):
    urgent = scan_queue.new_job("pull_request", priority=scan_queue.PULL_REQUEST_PRIORITY)
    await db.scans.insert_many(
        [_scan("normal"), _scan("urgent", job=urgent), _scan("overdue", started_at="2020")]
    )
    assert [(await scan_queue.claim(db, "w:1"))["id"] for _ in range(3)] == ["overdue", "urgent", "normal"]


@_with_db
async def test_two_workers_and_one_that_stalls(db):
    """The stalled one loses the scan. Its late result must not replace the other's."""
    await db.scans.insert_one(_scan("a"))
    stalled = await scan_queue.claim(db, "stalled:1")
    await db.scans.update_one({"id": "a"}, {"$set": {"lease.until": 0}})
    ended = asyncio.Event()

    async def job(raw, scan):
        scan_queue.hold(scan)
        await scan_queue.write(
            raw, scan["id"], {"status": "completed", "by": scan["lease"]["worker"], "lease": None}
        )
        ended.set()

    original, scan_worker.run_job = scan_worker.run_job, job
    worker = scan_worker.ScanWorker(db, slots=2, renew_s=0.05, idle_s=0.05)
    try:
        await worker.start()
        await asyncio.wait_for(ended.wait(), 10)
    finally:
        await worker.stop()
        scan_worker.run_job = original
    assert not await scan_queue.renew(db, {**stalled, "job": {**stalled["job"], "attempts": 1}}, "stalled:1")
    scan_queue.hold(stalled)
    with pytest.raises(scan_queue.ScanTakenAway):
        await scan_queue.write(db, "a", {"by": "stalled:1"})
    assert (await db.scans.find_one({"id": "a"}))["by"] == worker.name


@_with_db
async def test_one_webhook_delivered_many_times_at_once(db):
    repo = {"id": "r", "branch": "main"}
    calls = (enqueue_pull_request(db, repo, base_ref="main", head_sha="a" * 40, number=1) for _ in range(10))
    results = await asyncio.gather(*calls)
    assert sum(is_new for _, is_new in results) == 1 and len({scan_id for scan_id, _ in results}) == 1
    await db.scans.update_many({}, {"$set": {"status": "failed"}})
    assert (await enqueue_pull_request(db, repo, base_ref="main", head_sha="a" * 40, number=1))[1]


@_with_db
async def test_the_baseline_is_found_whether_scan_type_is_null_or_missing(db):
    done = {"repo_id": "r", "status": "completed"}
    await db.scans.insert_one({**done, "id": "old", "started_at": "1"})
    await db.scans.insert_one({**done, "id": "new", "started_at": "2", "scan_type": None})
    await db.scans.insert_one({**done, "id": "pr", "started_at": "3", "scan_type": "pull_request"})
    await db.vulnerabilities.insert_many([{"scan_id": s, "fingerprint": s} for s in ("old", "new", "pr")])
    assert (await known_findings(db, "r")).fingerprints == {"new"}


@_with_db
async def test_results_stored_per_scanner_survive_a_lost_worker(db):
    """Checkpoints on real MongoDB: tenant stamping, the unscoped-array write and the ending."""
    from db_client.tenant_scope import TenantDatabase
    from services.scan_pipeline import checkpoints
    from services.scan_pipeline.tracking import ScanContext
    from utils.scanner_health import ScanExecutionReport

    scoped = TenantDatabase(db, scan_jobs.system_principal("default"))
    # A fresh cached catalogue: otherwise triage fetches the real one from the internet.
    await db.kev_cache.insert_one({"id": "catalog", "cves": [], "fetched_at": datetime.now(UTC).isoformat()})
    lease = {"worker": "gone:1", "until": 0}
    await db.scans.insert_one(_scan("a", status="running", lease=lease))
    await db.repositories.insert_one({"id": "r", "tenant_id": "default"})
    report = ScanExecutionReport(scan_id="a")
    ctx = ScanContext("r", "a", "/gone", None, None, None, report)
    place = {"scan_id": "a", "repo_id": "r", "file_path": "a.py", "line_start": 3, "line_end": 3}
    finding = {**place, "title": "kept", "severity": "high"}
    stored = {"vulnerabilities": [finding], "quality_issues": [], "compliance_issues": []}
    checkpoint = checkpoints.Checkpoint(scoped, ctx, "c" * 40, lambda name, results: stored)
    await checkpoint.start(["semgrep", "gitleaks"])
    report.record_scanner_result("semgrep", success=True, findings_count=1)
    await checkpoint.save("semgrep", [])
    await db.scans.update_one({"id": "a"}, {"$set": {"job.attempts": scan_queue.MAX_ATTEMPTS}})

    for scan in await scan_queue.requeue_abandoned(db, "me:2"):
        await scan_jobs.report_given_up(db, scan)

    scan = await db.scans.find_one({"id": "a"})
    assert scan["status"] == "failed" and "interrupted twice" in scan["error_message"]
    assert [v["title"] for v in await db.vulnerabilities.find({"scan_id": "a"}).to_list(None)] == ["kept"]
    assert await db.scan_checkpoints.count_documents({}) == 0
