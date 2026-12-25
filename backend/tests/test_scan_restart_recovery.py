"""platform/V11: work started in the API process does not stay "running" after a restart."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from services import scan_recovery
from tests.api.memdb import MemDB

STARTED = datetime(2026, 1, 2, tzinfo=UTC)
OLD = (STARTED - timedelta(hours=1)).isoformat()


@pytest.mark.parametrize("scan_type", ["api_schemathesis", "recon_nuclei", "pentest", "dast"])
def test_background_scans_end_as_failed_with_the_reason(scan_type):
    async def scenario():
        db = MemDB()
        await db.scans.insert_one(
            {"id": "s", "repo_id": "r", "status": "queued", "scan_type": scan_type, "started_at": OLD}
        )
        await scan_recovery.end_interrupted_scans(db, STARTED)
        return await db.scans.find_one({"id": "s"})

    scan = asyncio.run(scenario())
    assert scan["status"] == "failed" and "restarted" in scan["error_message"]


def test_a_verification_cut_off_by_a_restart_is_not_left_pending(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path))

    async def scenario():
        db = MemDB()
        await db.vulnerabilities.insert_many(
            [
                {"id": "a", "validation_status": "pending_validation"},
                {"id": "b", "validation_status": "confirmed"},
            ]
        )
        lock = await scan_recovery.recover(db, STARTED)
        lock.close()
        return {v["id"]: v for v in db.vulnerabilities.docs}

    found = asyncio.run(scenario())
    assert found["a"]["validation_status"] == "validation_interrupted"
    assert "restarted" in found["a"]["verification_evidence"]
    assert found["b"]["validation_status"] == "confirmed"
