"""Scans cut off by a server restart are ended, and nothing else is touched."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta

import pytest

from services import scan_recovery
from services.scan_state import ACTIVE_STATUSES
from tests.api.memdb import MemDB

STARTED = datetime(2026, 1, 2, tzinfo=UTC)
OLD, NEW = ((STARTED + timedelta(hours=h)).isoformat() for h in (-1, 1))


def _scan(name, status="running", started_at=OLD, tenant="default", **extra):
    return {
        "id": name,
        "repo_id": name,
        "tenant_id": tenant,
        "status": status,
        "started_at": started_at,
        **extra,
    }


async def _db(*scans, repo_status="scanning"):
    db = MemDB()
    for scan in scans:
        await db.scans.insert_one(scan)
        repo = {"id": scan["repo_id"], "tenant_id": scan["tenant_id"], "scan_status": repo_status}
        await db.repositories.insert_one(repo)
    return db


async def _statuses(db, name):
    scan = await db.scans.find_one({"id": name})
    repo = await db.repositories.find_one({"id": name})
    return scan["status"], repo["scan_status"]


def test_active_statuses():
    assert {"queued", "running", "normalizing", "scanning"} <= set(ACTIVE_STATUSES)
    assert not {"pending", "completed", "partial", "failed", "cancelled", "timeout"} & set(ACTIVE_STATUSES)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["queued", "running", "normalizing", "scanning"])
async def test_interrupted_scan_fails_with_a_reason(status):
    db = await _db(_scan("a", status, tenant="other"))
    assert await scan_recovery.end_interrupted_scans(db, STARTED) == 1
    assert await _statuses(db, "a") == ("failed", "failed")
    scan = await db.scans.find_one({"id": "a"})
    assert "restarted" in scan["error_message"] and scan["completed_at"]
    assert await scan_recovery.end_interrupted_scans(db, STARTED) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scan",
    [
        _scan("a", started_at=NEW),
        _scan("a", "completed"),
        _scan("a", execution="runner"),
        _scan("a", job={"kind": "repository"}),
    ],
)
async def test_other_scans_are_left_alone(scan):
    db = await _db(scan, repo_status="completed")
    assert await scan_recovery.end_interrupted_scans(db, STARTED) == 0
    assert await _statuses(db, "a") == (scan["status"], "completed")


@pytest.mark.asyncio
async def test_repository_status_follows_its_scans():
    db = await _db(_scan("cancelled", "cancelled"), _scan("live", started_at=NEW))
    await db.repositories.insert_one({"id": "new", "tenant_id": "default", "scan_status": "pending"})
    await scan_recovery.end_interrupted_scans(db, STARTED)
    assert await _statuses(db, "cancelled") == ("cancelled", "failed")
    assert await _statuses(db, "live") == ("running", "scanning")
    assert (await db.repositories.find_one({"id": "new"}))["scan_status"] == "pending"


def test_only_old_checkouts_are_removed(tmp_path):
    for name in ("repo-1a2b3c4d", "repo-fix-1a2b3c4d", "someone-elses", "live-1a2b3c4d"):
        (tmp_path / name / ".git").mkdir(parents=True)
        when = STARTED.timestamp() + (60 if name.startswith("live") else -60)
        os.utime(tmp_path / name, (when, when))
    assert scan_recovery.remove_checkouts(tmp_path, STARTED) == 2
    assert {p.name for p in tmp_path.iterdir()} == {"someone-elses", "live-1a2b3c4d"}


@pytest.mark.asyncio
async def test_waits_until_the_previous_server_is_gone(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path))
    db = await _db(_scan("a"))
    previous = scan_recovery.acquire_lock(tmp_path)
    task = asyncio.create_task(scan_recovery.recover(db, STARTED, retry_seconds=0.01))
    await asyncio.sleep(0.05)
    assert await _statuses(db, "a") == ("running", "scanning")
    previous.close()
    lock = await asyncio.wait_for(task, 5)
    assert await _statuses(db, "a") == ("failed", "failed")
    assert scan_recovery.acquire_lock(tmp_path) is None
    lock.close()


def test_a_separate_workers_checkout_is_kept_but_not_its_earlier_attempt(tmp_path):
    for name in ("acme__r-1-1a2b3c4d", "acme__r-2-1a2b3c4d"):
        (tmp_path / name).mkdir()
        os.utime(tmp_path / name, (0, 0))
    assert scan_recovery.remove_checkouts(tmp_path, STARTED, frozenset({"r-2-1a2b3c4d"})) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["acme__r-2-1a2b3c4d"]
