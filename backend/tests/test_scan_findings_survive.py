"""What finished scanners found is stored however the scan ends.

platform/V7 and sast-wrappers/V7.
"""

from __future__ import annotations

import asyncio

import pytest

from db_client.tenant_scope import TenantDatabase
from services import scan_jobs, scan_queue
from services.scan_pipeline import collect, runner
from services.scan_pipeline.spec import ScannerSpec
from tests.api.memdb import MemDB
from tests.test_scan_pipeline import _Settings


def _finding(title: str, line: int = 3) -> dict:
    return {"title": title, "severity": "high", "file_path": "app.py", "line_start": line, "line_end": line}


async def _fast(ctx):
    return [_finding("found early")]


async def _other(ctx):
    return [_finding("another flaw", 40)]


def _app() -> str:
    return "".join(f"line_{n} = {n}\n" for n in range(1, 60))


async def _slow(ctx):
    await asyncio.sleep(60)
    return []


async def _no_kev_feed(*_args, **_kwargs) -> frozenset[str]:
    """The known-exploited list is fetched from the internet; tests stay local."""
    return frozenset()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    checkout = tmp_path / "repo"
    checkout.mkdir()
    (checkout / "app.py").write_text(_app())
    monkeypatch.setattr(collect, "ALL_SCANNERS", _specs(_slow))
    monkeypatch.setattr(runner, "settings_manager", _Settings())
    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", _no_kev_feed)
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    monkeypatch.setenv("FORTKNOXX_SCANNER_CANARY", "0")
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "1")
    return checkout


def _specs(second) -> tuple[ScannerSpec, ...]:
    return (ScannerSpec("semgrep", None, _fast), ScannerSpec("gitleaks", None, second))


@pytest.fixture(autouse=True)
def _aggregate_dicts(monkeypatch):
    monkeypatch.setattr(collect, "AGGREGATION", (("add_enhanced_security", ("semgrep", "gitleaks")),))


def _scoped(db: MemDB) -> TenantDatabase:
    return TenantDatabase(db, scan_jobs.system_principal("default"))


async def _db(**scan) -> MemDB:
    db = MemDB()
    base = {"id": "s", "repo_id": "r", "tenant_id": "default", "status": "queued", "started_at": "1"}
    await db.scans.insert_one({**base, **scan})
    await db.repositories.insert_one({"id": "r", "tenant_id": "default"})
    return db


async def _stored(db):
    scan = await db.scans.find_one({"id": "s"})
    titles = [v["title"] for v in await db.vulnerabilities.find({"scan_id": "s"}).to_list(None)]
    return scan, titles


def _runs(scan: dict) -> dict:
    return {run["name"]: run for run in scan["scanner_runs"]}


async def _until(check) -> None:
    for _ in range(500):
        if await check():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition never met")


async def _finished(db, name: str) -> bool:
    return await db.scan_checkpoints.find_one({"scanner": name, "kind": "done"}) is not None


def test_total_timeout_keeps_what_finished_scanners_found(repo):
    async def scenario():
        db = await _db()
        await runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert scan["status"] == "timed_out" and titles == ["found early"]
    assert _runs(scan)["semgrep"]["status"] == "completed"
    assert "time limit" in _runs(scan)["gitleaks"]["error"]
    assert scan["vulnerabilities_count"] == 1 and scan["security_score"] is None
    assert db.repositories.docs[0]["scan_status"] == "timed_out"
    assert not db.scan_checkpoints.docs and not repo.exists()


def test_a_crash_after_the_scanners_keeps_their_findings(repo, monkeypatch):
    monkeypatch.setattr(collect, "ALL_SCANNERS", _specs(_other))

    async def boom(db, ctx):
        raise RuntimeError("canary store down")

    monkeypatch.setattr("services.scan_pipeline.canary.apply", lambda *a: boom(None, None))

    async def scenario():
        db = await _db()
        await runner.process_scan_with_timeout(db, "r", "s", str(repo))
        return await _stored(db)

    scan, titles = asyncio.run(scenario())
    assert scan["status"] == "failed" and len(titles) == 2
    assert "canary store down" in scan["error_message"]


@pytest.mark.parametrize("noticed_by", ["worker", "next write"])
def test_cancel_keeps_what_finished_scanners_found(repo, monkeypatch, noticed_by):
    release = asyncio.Event()

    async def gated(ctx):
        await release.wait()
        return [_finding("too late")]

    monkeypatch.setattr(collect, "ALL_SCANNERS", _specs(gated))

    async def scenario():
        db = await _db()
        job = asyncio.create_task(runner.process_scan_with_timeout(db, "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        await db.scans.update_one({"id": "s"}, {"$set": {"status": "cancelled"}})
        if noticed_by == "worker":
            job.cancel()
        else:
            release.set()
        await asyncio.gather(job, return_exceptions=True)
        return await _stored(db)

    scan, titles = asyncio.run(scenario())
    assert scan["status"] == "cancelled" and titles == ["found early"]
    assert "cancelled" in _runs(scan)["gitleaks"]["error"]


def test_a_stopping_server_leaves_the_scan_to_be_run_again(repo):
    async def scenario():
        db = await _db()
        job = asyncio.create_task(runner.process_scan_with_timeout(db, "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert scan["status"] == "running" and titles == []
    assert db.scan_checkpoints.docs


def test_a_scan_that_keeps_losing_its_worker_is_finished_from_what_was_stored(repo, monkeypatch):
    monkeypatch.setattr(scan_queue, "MAX_ATTEMPTS", 1)

    async def scenario():
        db = await _db(job=scan_queue.new_job("repository"))
        claimed = await scan_queue.claim(db, "gone:1")
        job = asyncio.create_task(runner.process_scan_with_timeout(_scoped(db), "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        job.cancel()  # the worker dies: nothing else of it runs
        await asyncio.gather(job, return_exceptions=True)
        await db.scans.update_one({"id": "s"}, {"$set": {"lease.until": 0}})
        for scan in await scan_queue.requeue_abandoned(db, "me:2"):
            await scan_jobs.report_given_up(db, scan)
        assert claimed
        return await _stored(db)

    scan, titles = asyncio.run(scenario())
    assert scan["status"] == "failed" and titles == ["found early"]
    assert "interrupted twice" in scan["error_message"]


def test_a_second_attempt_does_not_repeat_finished_scanners(repo, monkeypatch):
    ran: list[str] = []

    async def first(ctx):
        ran.append("semgrep")
        return [_finding("found early")]

    async def scenario():
        db = await _db(commit_sha="a" * 40)
        monkeypatch.setattr(
            collect,
            "ALL_SCANNERS",
            (ScannerSpec("semgrep", None, first), ScannerSpec("gitleaks", None, _slow)),
        )
        job = asyncio.create_task(runner.process_scan_with_timeout(db, "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        repo.mkdir()
        (repo / "app.py").write_text(_app())
        monkeypatch.setattr(
            collect,
            "ALL_SCANNERS",
            (ScannerSpec("semgrep", None, first), ScannerSpec("gitleaks", None, _other)),
        )
        await runner.process_scan_with_timeout(db, "r", "s", str(repo))
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert ran == ["semgrep"]
    assert scan["status"] == "completed" and len(titles) == 2
    assert scan["scan_results"] == {"semgrep": 1, "gitleaks": 1, "fortknoxx_dataflow": 0}
    assert not db.scan_checkpoints.docs


def test_a_cancelled_scan_nobody_is_running_is_finished_by_the_worker(repo):
    async def scenario():
        db = await _db()
        job = asyncio.create_task(runner.process_scan_with_timeout(_scoped(db), "r", "s", str(repo)))
        await _until(lambda: _finished(db, "semgrep"))
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        await db.scans.update_one(
            {"id": "s"}, {"$set": {"status": "cancelled", "job": {"kind": "repository"}}}
        )
        await scan_jobs.finish_orphans(db)
        return db, *(await _stored(db))

    db, scan, titles = asyncio.run(scenario())
    assert scan["status"] == "cancelled" and titles == ["found early"]
    assert not db.scan_checkpoints.docs


def test_scanners_run_side_by_side_within_the_bound(repo, monkeypatch):
    running: list[int] = [0, 0]  # now, most

    async def busy(ctx):
        running[0] += 1
        running[1] = max(running)
        await asyncio.sleep(0.05)
        running[0] -= 1
        return []

    specs = tuple(ScannerSpec(f"tool{n}", None, busy) for n in range(6))
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "3")

    async def scenario():
        db = await _db()
        await runner.process_scan_with_timeout(db, "r", "s", str(repo))
        return await db.scans.find_one({"id": "s"})

    scan = asyncio.run(scenario())
    assert running[1] == 3
    assert [r["name"] for r in scan["scanner_runs"]] == [s.name for s in specs]
    assert list(scan["scan_results"]) == [s.name for s in specs] + ["fortknoxx_dataflow"]


def test_one_slow_scanner_does_not_use_up_the_others_time(repo, monkeypatch):
    monkeypatch.setattr(
        collect, "ALL_SCANNERS", (ScannerSpec("gitleaks", None, _slow), ScannerSpec("semgrep", None, _fast))
    )
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "3")

    async def scenario():
        db = await _db()
        await runner.process_scan_with_timeout(db, "r", "s", str(repo), timeout_override=1)
        return await _stored(db)

    scan, titles = asyncio.run(scenario())
    assert scan["status"] == "timed_out" and titles == ["found early"]
