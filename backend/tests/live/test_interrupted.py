"""A live scan that stops early keeps what it found (dast-orchestration/V3)."""

from __future__ import annotations

import asyncio

import pytest

from services import scan_control
from tests.live.support import database, runs, scan, stored

USER = {"bearer_token": "a.b.c"}


def _breaking_nosql(monkeypatch: pytest.MonkeyPatch, effect) -> None:
    class _Probe:
        def __init__(self, **kwargs):
            pass

        async def probe(self, *args, **kwargs):
            await effect()
            return []

    monkeypatch.setattr("engines.specialized.nosql_probe.NoSqlProbe", _Probe)


def _header_findings(db) -> list[str]:
    return [f["title"] for f in db.vulnerabilities.docs if f["detected_by"] == "HeaderProbe"]


@pytest.mark.asyncio
async def test_should_keep_findings_when_a_stage_crashes(monkeypatch):
    async def crash():
        raise RuntimeError("boom")

    _breaking_nosql(monkeypatch, crash)
    db = database()

    result = await scan(db, enable_nosql=True)

    assert len(_header_findings(db)) == 3
    assert result["status"] == "partial" == stored(db)["status"]
    assert runs(db)["NoSqlProbe"]["status"] == "failed"
    assert "NoSqlProbe" in stored(db)["error_message"]
    assert stored(db)["vulnerabilities_count"] + stored(db)["review_count"] == len(db.vulnerabilities.docs)


@pytest.mark.asyncio
async def test_should_keep_findings_and_a_ledger_when_cancelled(monkeypatch):
    async def cancel():
        scan_control.request_cancel("s1")

    _breaking_nosql(monkeypatch, cancel)
    db = database()

    result = await scan(db, enable_nosql=True, enable_dom_xss=False)

    assert result["status"] == "cancelled" == stored(db)["status"]
    assert len(_header_findings(db)) == 3
    ledger = stored(db)["coverage_ledger"]
    assert ledger["scan_completeness"] == "PARTIAL"
    assert runs(db)["NoSqlProbe"]["status"] == "partial"
    assert runs(db)["HeaderProbe"]["status"] == "completed"
    assert "cancel" in stored(db)["error_message"]


@pytest.mark.asyncio
async def test_should_keep_findings_when_the_scan_runs_out_of_time(monkeypatch):
    control = scan_control.register("s1", timeout_s=3600)

    async def expire():
        control.started_at -= 7200

    _breaking_nosql(monkeypatch, expire)
    db = database()

    result = await scan(db, enable_nosql=True, control=control)

    assert result["status"] == "timed_out" == stored(db)["status"]
    assert len(_header_findings(db)) == 3
    assert stored(db)["coverage_ledger"]["scan_completeness"] == "PARTIAL"


@pytest.mark.asyncio
async def test_should_keep_findings_when_the_task_is_cancelled(monkeypatch):
    async def stop_the_task():
        raise asyncio.CancelledError

    _breaking_nosql(monkeypatch, stop_the_task)
    db = database()

    with pytest.raises(asyncio.CancelledError):
        await scan(db, enable_nosql=True)

    assert len(_header_findings(db)) == 3
    assert stored(db)["status"] == "failed"
    assert "interrupted" in stored(db)["error_message"]


@pytest.mark.asyncio
async def test_should_leave_a_queued_scan_to_be_run_again_when_its_task_is_cancelled(monkeypatch):
    async def stop_the_task():
        raise asyncio.CancelledError

    _breaking_nosql(monkeypatch, stop_the_task)
    db = database()
    db.scans.docs[0]["job"] = {"kind": "live"}

    with pytest.raises(asyncio.CancelledError):
        await scan(db, enable_nosql=True)

    assert stored(db)["status"] == "running"


@pytest.mark.asyncio
async def test_should_not_stay_running_when_the_ending_cannot_be_built(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("services.live_finish.correlate_attack_chains", broken)
    db = database()

    result = await scan(db)

    assert result["status"] == "failed" == stored(db)["status"]
    assert len(_header_findings(db)) == 3


@pytest.mark.asyncio
async def test_should_not_call_a_scan_complete_when_a_cancel_wins_the_last_write(monkeypatch):
    db = database()

    def cancelled_elsewhere(*args, **kwargs):
        db.scans.docs[0]["status"] = "cancelled"
        return []

    monkeypatch.setattr("services.live_finish.correlate_attack_chains", cancelled_elsewhere)

    result = await scan(db)

    assert result["status"] == "cancelled" == stored(db)["status"]
    assert stored(db)["scan_completeness"] == "PARTIAL"
    assert stored(db)["coverage_ledger"]["scan_completeness"] == "PARTIAL"


@pytest.mark.asyncio
async def test_should_write_a_ledger_when_a_cancelled_queued_task_is_stopped(monkeypatch):
    db = database()
    db.scans.docs[0]["job"] = {"kind": "live"}

    async def cancelled_by_the_api():
        db.scans.docs[0]["status"] = "cancelled"
        raise asyncio.CancelledError

    _breaking_nosql(monkeypatch, cancelled_by_the_api)

    with pytest.raises(asyncio.CancelledError):
        await scan(db, enable_nosql=True)

    assert stored(db)["status"] == "cancelled"
    assert stored(db)["coverage_ledger"]["scan_completeness"] == "PARTIAL"
