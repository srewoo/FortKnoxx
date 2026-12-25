"""An unfinished scan keeps no score, and a restart only ends what it cut off.

Review defects D5 and D8.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from services import scan_recovery, verify_sandbox
from services.triage_effects import recount_scan
from tests.api.memdb import MemDB


@pytest.mark.parametrize(("stored", "expected"), [(None, None), (40, 100)])
def test_a_dismissal_does_not_give_an_unfinished_scan_a_score(stored, expected):
    async def scenario():
        db = MemDB()
        await db.scans.insert_one({"id": "s", "status": "timed_out", "security_score": stored})
        await recount_scan(db, "s")
        return await db.scans.find_one({"id": "s"})

    scan = asyncio.run(scenario())
    assert scan["security_score"] == expected and scan["vulnerabilities_count"] == 0


def test_a_recheck_started_after_the_restart_is_left_running():
    started = datetime.now(UTC)
    earlier, later = (
        (started - timedelta(minutes=1)).isoformat(),
        (started + timedelta(seconds=5)).isoformat(),
    )

    async def scenario():
        db = MemDB()
        for name, at in (("old", earlier), ("new", later), ("unstamped", None)):
            stamp = {"verification_requested_at": at} if at else {}
            await db.vulnerabilities.insert_one(
                {"id": name, "validation_status": "pending_validation", **stamp}
            )
        await scan_recovery.end_interrupted_verifications(db, started)
        return {d["id"]: d["validation_status"] for d in db.vulnerabilities.docs}

    assert asyncio.run(scenario()) == {
        "old": "validation_interrupted",
        "new": "pending_validation",
        "unstamped": "validation_interrupted",
    }


def test_asking_for_a_recheck_records_when():
    update = verify_sandbox.pending_recheck("non_destructive")
    assert update["validation_status"] == "pending_validation"
    assert datetime.fromisoformat(update["verification_requested_at"]).tzinfo
