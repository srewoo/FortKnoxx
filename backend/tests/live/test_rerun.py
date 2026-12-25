"""A queued scan that is run again replaces what its first attempt stored (review D1)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from services import scan_control
from tests.live.support import database, guarded_scan, scan, site, stored


class _Zap:
    def __init__(self, stop: bool) -> None:
        self.stop, self.last_status = stop, "completed"

    async def scan_target(self, *args, **kwargs):
        if self.stop:
            raise asyncio.CancelledError
        return []


async def _stopped_then_run_again(db, between=lambda: None):
    db.scans.docs[0]["job"] = {"kind": "live"}
    with pytest.raises(asyncio.CancelledError):
        await scan(db, zap_scanner=_Zap(stop=True))
    between()
    db.scans.docs[0]["status"] = "queued"  # what give_back / requeue_abandoned do
    await scan(db, zap_scanner=_Zap(stop=False))


def _titles(db) -> list[str]:
    return sorted(f["title"] for f in db.vulnerabilities.docs)


@pytest.mark.asyncio
async def test_should_not_store_a_finding_twice():
    db = database()

    await _stopped_then_run_again(db)

    assert len(_titles(db)) == len(set(_titles(db))) == 3
    assert stored(db)["vulnerabilities_count"] + stored(db)["review_count"] == 3


@pytest.mark.asyncio
async def test_should_keep_a_decision_made_between_the_two_attempts():
    db = database()

    def decide() -> None:
        db.vulnerabilities.docs[0].update(
            triage_status="needs_triage", triage_owner="sam", triage_updated_at="2026-12-01"
        )

    await _stopped_then_run_again(db, decide)

    assert len(_titles(db)) == 3
    decided = [f for f in db.vulnerabilities.docs if f.get("triage_owner") == "sam"]
    assert [f["triage_status"] for f in decided] == ["needs_triage"]


@pytest.mark.asyncio
async def test_should_leave_the_findings_of_other_scans_alone():
    db = database()
    other = {"id": "old", "scan_id": "s0", "repo_id": "r1", "title": "Earlier"}
    db.vulnerabilities.docs.append(other)

    await _stopped_then_run_again(db)

    assert "Earlier" in _titles(db) and len(_titles(db)) == 4


@pytest.mark.asyncio
async def test_should_keep_a_decided_finding_the_second_attempt_does_not_find_again():
    db = database()

    def decide() -> None:
        db.vulnerabilities.docs.append(
            {
                "id": "gone",
                "scan_id": "s1",
                "repo_id": "r1",
                "title": "Seen only once",
                "fingerprint": "f0",
                "triage_status": "false_positive",
                "triage_updated_at": "2026-12-01",
            }
        )

    await _stopped_then_run_again(db, decide)

    assert "Seen only once" in _titles(db)
    assert stored(db)["vulnerabilities_count"] + stored(db)["review_count"] == len(db.vulnerabilities.docs)


async def _stopped_first_attempt():
    db = database()
    db.scans.docs[0]["job"] = {"kind": "live"}
    with pytest.raises(asyncio.CancelledError):
        await scan(db, zap_scanner=_Zap(stop=True))
    db.scans.docs[0]["status"] = "queued"
    return db, _titles(db)


def _counted(db) -> int:
    return stored(db)["vulnerabilities_count"] + stored(db)["review_count"]


@pytest.mark.asyncio
async def test_should_keep_the_first_attempts_findings_when_the_target_is_down_on_the_second():
    db, first = await _stopped_first_attempt()

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    await scan(db, down)

    assert stored(db)["status"] == "failed"
    assert len(first) == 3 and _titles(db) == first
    assert _counted(db) == 3
    assert any("earlier attempt" in w for w in stored(db)["warnings"])


@pytest.mark.asyncio
async def test_should_keep_the_first_attempts_findings_when_the_second_is_cancelled_early():
    db, first = await _stopped_first_attempt()

    def cancel(request: httpx.Request) -> httpx.Response:
        scan_control.request_cancel("s1")
        return site(request)

    await guarded_scan(db, cancel)

    assert stored(db)["status"] == "cancelled"
    assert _titles(db) == first and _counted(db) == 3


@pytest.mark.asyncio
async def test_should_drop_what_a_completed_second_attempt_no_longer_finds():
    db, _ = await _stopped_first_attempt()
    stale = {"id": "stale", "scan_id": "s1", "repo_id": "r1", "title": "Fixed since", "fingerprint": "f1"}
    db.vulnerabilities.docs.append(stale)

    await scan(db, zap_scanner=_Zap(stop=False))

    assert stored(db)["status"] == "completed"
    assert "Fixed since" not in _titles(db) and len(_titles(db)) == _counted(db) == 3
    assert not stored(db).get("warnings")


@pytest.mark.asyncio
async def test_should_keep_both_places_when_only_one_of_two_alike_is_seen_again():
    """Two rows can share one identity (ids collapse to {id}); one new finding replaces one of them."""
    from services.live_rerun import EarlierAttempt

    db = database()
    rows = [
        {"id": i, "scan_id": "s1", "repo_id": "r1", "fingerprint": "f", "file_path": f"/api/o/{i}"}
        for i in ("1", "2")
    ]
    db.vulnerabilities.docs += rows
    earlier = EarlierAttempt(db, "s1", "r1")
    await earlier.load()

    replaced = await earlier.take_over([{"fingerprint": "f", "file_path": "/api/o/2"}])

    assert replaced == {"2"}
    assert [r["id"] for r in db.vulnerabilities.docs] == ["1"]
