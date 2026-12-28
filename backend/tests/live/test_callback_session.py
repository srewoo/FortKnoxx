"""A live scan carries a callback session: unused unless a check asks, ended with the scan (ADR-026)."""

from __future__ import annotations

import pytest

from engines.api_testing.oob import HTTPOOBProvider, OOBPayload
from engines.api_testing.oob_oracle import OOBSession
from services import dast_orchestrator
from services.live_context import LiveContext
from tests.api.memdb import MemDB
from tests.live.support import database, scan, stored


class Listener:
    def __init__(self):
        self.closed = False

    async def new_payload(self):
        return OOBPayload(cid="c1", url="http://oob.test/i/c1")

    async def interactions(self, cid):
        return []

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_should_contact_no_listener_during_a_scan_that_asks_for_no_address(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "oob_server")
    monkeypatch.setenv("FORTKNOXX_OOB_URL", "http://oob.test")
    monkeypatch.setenv("FORTKNOXX_OOB_TOKEN", "t")
    monkeypatch.setattr(HTTPOOBProvider, "from_env", lambda *a, **k: pytest.fail("listener contacted"))
    db = database()
    await scan(db)
    assert "callbacks" not in stored(db)


@pytest.mark.asyncio
async def test_should_end_the_session_when_the_scan_ends_and_record_its_use(monkeypatch):
    listener, seen = Listener(), []
    real = dast_orchestrator._scan

    async def asks_for_an_address(ctx, control):
        seen.append(await ctx.callbacks.fresh())
        return await real(ctx, control)

    monkeypatch.setattr(dast_orchestrator, "_scan", asks_for_an_address)
    monkeypatch.setattr(
        dast_orchestrator, "LiveContext",
        lambda **kw: LiveContext(callbacks=OOBSession(kw["scan_id"], provider=listener), **kw),
    )  # fmt: skip
    db = database()
    await scan(db)
    assert seen[0].cid == "c1" and listener.closed
    assert stored(db)["callbacks"] == {
        "status": "used", "reason": "", "addresses_issued": 1, "fetched": 0, "looked_up_only": 0,
        "warnings": []}  # fmt: skip


@pytest.mark.asyncio
async def test_should_record_why_a_check_that_asked_got_no_address(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    db = MemDB()
    await db.scans.insert_one({"id": "s"})
    ctx = LiveContext(db=db, scan_id="s", repo_id="r", target_url="http://app.test")
    assert await ctx.callbacks.fresh() is None
    await ctx.end_callbacks()
    saved = await db.scans.find_one({"id": "s"})
    assert saved["callbacks"]["status"] == "not_run" and "switched off" in saved["callbacks"]["reason"]
