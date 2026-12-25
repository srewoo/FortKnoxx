"""Storing what was found survives the worker's cancel and a cancel that lands during it.

Review defects D1, D2, D7, D9.
"""

from __future__ import annotations

import asyncio

import pytest

from services import scan_jobs, scan_queue
from services.scan_pipeline import collect, runner, salvage
from services.scan_pipeline.spec import ScannerSpec
from services.scan_worker import ScanWorker
from tests.test_scan_findings_survive import (
    _aggregate_dicts,  # noqa: F401 - fixture
    _db,
    _fast,
    _finished,
    _scoped,
    _slow,
    _stored,
    _until,
    repo,  # noqa: F401 - fixture
)

_TRIAGE_DELAY_S = 0.5


def _slow_triage(monkeypatch, during=None) -> None:
    real = salvage.refine

    async def refine(vulns, ctx, db):
        if during:
            await during()
        await asyncio.sleep(_TRIAGE_DELAY_S)
        return await real(vulns, ctx, db)

    monkeypatch.setattr(salvage, "refine", refine)


async def _claimed():
    db = await _db(job=scan_queue.new_job("repository"))
    return db, await scan_queue.claim(db, "me:1")


def _scan_the_checkout(monkeypatch, path) -> None:
    async def scan(db, scan, repo_doc, token):
        await runner.process_scan_with_timeout(db, "r", "s", str(path))

    async def no_token(*_):
        return None

    monkeypatch.setattr(scan_jobs, "_scan_repository", scan)
    monkeypatch.setattr(scan_jobs, "clone_token", no_token)
    monkeypatch.setattr(scan_jobs.deps, "get_git_integration", lambda: None)


@pytest.mark.parametrize("renew_s", [0.05, 5.0])
def test_the_worker_does_not_cancel_the_storing_of_a_cancelled_scan(repo, monkeypatch, renew_s):  # noqa: F811
    release = asyncio.Event()

    async def gated(ctx):
        await release.wait()
        return []

    specs = (ScannerSpec("semgrep", None, _fast), ScannerSpec("gitleaks", None, gated))
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)
    _scan_the_checkout(monkeypatch, repo)
    _slow_triage(monkeypatch)

    async def scenario():
        db, claimed = await _claimed()
        worker = ScanWorker(db, slots=1, renew_s=renew_s)
        worker.name = "me:1"
        running = asyncio.create_task(worker._run(claimed))
        await _until(lambda: _finished(db, "semgrep"))
        await db.scans.update_one({"id": "s"}, {"$set": {"status": "cancelled"}})
        release.set()  # the scanner's checkpoint write notices the cancel before the worker does
        await running
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert scan["status"] == "cancelled" and titles == ["found early"]
    assert scan["scanner_runs"] and not db.scan_checkpoints.docs


def test_a_second_cancel_still_stops_a_salvage(repo, monkeypatch):  # noqa: F811
    async def forever():
        await asyncio.sleep(60)

    _slow_triage(monkeypatch, during=forever)

    async def scenario():
        db = await _db()
        job = asyncio.create_task(
            runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        )
        await asyncio.sleep(1.3)
        job.cancel()
        await asyncio.sleep(0.1)
        assert not job.done()  # one cancel waits for the findings to be stored
        job.cancel()
        await asyncio.wait_for(asyncio.gather(job, return_exceptions=True), timeout=5)
        return db

    db = asyncio.run(scenario())
    assert db.scan_checkpoints.docs  # left for the worker's sweep


def test_a_cancel_during_the_triage_of_a_timed_out_scan_keeps_a_consistent_record(repo, monkeypatch):  # noqa: F811
    async def scenario():
        db = await _db()

        async def cancel():
            await db.scans.update_one({"id": "s"}, {"$set": {"status": "cancelled"}})

        _slow_triage(monkeypatch, during=cancel)
        await runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert scan["status"] == "cancelled" and titles == ["found early"]
    assert scan["vulnerabilities_count"] == 1 and scan["scanner_runs"]
    assert db.repositories.docs[0]["scan_status"] == "cancelled"
    assert not db.scan_checkpoints.docs


def test_a_scan_deleted_while_being_stored_leaves_nothing_behind(repo, monkeypatch):  # noqa: F811
    async def scenario():
        db = await _db()

        async def delete():
            await db.scans.delete_one({"id": "s"})

        _slow_triage(monkeypatch, during=delete)
        with pytest.raises(scan_queue.ScanTakenAway):
            await runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        return db

    db = asyncio.run(scenario())
    assert not db.vulnerabilities.docs
    assert db.repositories.docs[0].get("scan_status") is None


def test_the_workers_sweep_finishes_an_orphaned_scan(repo):  # noqa: F811
    async def scenario():
        db = await _db()
        job = asyncio.create_task(runner.process_scan_with_timeout(_scoped(db), "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        await db.scans.update_one(
            {"id": "s"}, {"$set": {"status": "cancelled", "job": {"kind": "repository"}}}
        )
        await ScanWorker(db, slots=1)._clean()
        return await _stored(db)

    scan, titles = asyncio.run(scenario())
    assert scan["status"] == "cancelled" and titles == ["found early"]


def test_a_bad_concurrency_setting_stops_the_worker_from_starting(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "many")

    async def scenario():
        db = await _db()
        worker = ScanWorker(db, slots=1)
        try:
            await worker.start()
        finally:
            await worker.stop()

    with pytest.raises(OSError, match="FORTKNOXX_SCANNER_CONCURRENCY"):
        asyncio.run(scenario())


def test_the_package_list_of_a_finished_syft_run_is_kept(repo, monkeypatch):  # noqa: F811
    async def syft(ctx):
        ctx.cyclonedx = b'{"bomFormat": "CycloneDX"}'
        return []

    specs = (ScannerSpec("syft", None, syft), ScannerSpec("gitleaks", None, _slow))
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)

    async def scenario():
        db = await _db()
        await runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        return db

    db = asyncio.run(scenario())
    assert db.sboms.docs and db.sboms.docs[0]["scan_id"] == "s"
