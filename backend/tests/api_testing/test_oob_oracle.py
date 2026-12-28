"""A scan's callback addresses: off by default, never read as "safe" when the listener is not there."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

from engines.api_testing import oob_oracle
from engines.api_testing.oob import HTTPOOBProvider, Interaction, OOBError, OOBPayload
from engines.api_testing.oob_oracle import OOBSession

sys.path.insert(0, str(Path(__file__).parents[3] / "apps/oob-server/src"))


class FakeProvider:
    def __init__(self, hits=(), fail=False):
        self.hits, self.fail, self.closed, self.asked = list(hits), fail, False, 0
        self.warnings = ("public_base_unreachable",)

    async def new_payload(self):
        self.asked += 1
        if self.fail:
            raise OOBError("down")
        return OOBPayload(cid=f"c{self.asked}", url=f"http://oob.test/i/c{self.asked}")

    async def interactions(self, cid):
        if self.fail:
            raise OOBError("down")
        return [h for h in self.hits if h.cid == cid]

    async def close(self):
        self.closed = True


def _hit(cid, via="path"):
    return Interaction(cid=cid, ts=1.0, method="GET", path="/", remote_addr="10.0.0.9", via=via)


@pytest.mark.asyncio
async def test_should_contact_nothing_and_say_why_when_switched_off(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    monkeypatch.setenv("FORTKNOXX_OOB_URL", "http://oob.test")
    monkeypatch.setenv("FORTKNOXX_OOB_TOKEN", "t")
    monkeypatch.setattr(HTTPOOBProvider, "from_env", lambda *a, **k: pytest.fail("listener contacted"))
    session = OOBSession("s")
    assert await session.fresh() is None and session.unavailable == oob_oracle.OFF
    assert session.summary()["status"] == "not_run"


@pytest.mark.asyncio
async def test_should_say_not_configured_when_switched_on_without_a_listener(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "oob_server")
    monkeypatch.delenv("FORTKNOXX_OOB_URL", raising=False)
    session = OOBSession("s")
    assert await session.fresh() is None and "configured" in session.unavailable


@pytest.mark.asyncio
async def test_should_ask_an_unreachable_listener_once_per_scan():
    provider = FakeProvider(fail=True)
    session = OOBSession("s", provider=provider)
    assert await session.fresh() is None and await session.fresh() is None
    assert provider.asked == 1 and session.unavailable == oob_oracle.UNREACHABLE


@pytest.mark.asyncio
async def test_should_prove_only_a_fetch_and_leave_a_lookup_undecided():
    provider = FakeProvider()
    session = OOBSession("s", provider=provider)
    fetched, looked_up, silent = [await session.fresh() for _ in range(3)]
    provider.hits = [_hit(fetched.cid), _hit(looked_up.cid, via="dns")]
    proven = await session.verdict(fetched.cid, timeout_s=0)
    lookup = await session.verdict(looked_up.cid, timeout_s=0)
    nothing = await session.verdict(silent.cid, timeout_s=0)
    assert proven.passed and proven.kind == "callback" and "10.0.0.9" not in proven.detail
    assert not lookup.passed and "looked up" in lookup.undecided
    assert not nothing.passed and "loopback" in nothing.undecided  # the listener's own warning
    assert session.summary() | {"warnings": []} == {
        "status": "used", "reason": "", "addresses_issued": 3, "fetched": 1, "looked_up_only": 1,
        "warnings": []}  # fmt: skip


@pytest.mark.asyncio
async def test_should_not_read_silence_as_safe_when_the_listener_stops_answering():
    provider = FakeProvider()
    session = OOBSession("s", provider=provider)
    payload = await session.fresh()
    provider.fail = True
    verdict = await session.verdict(payload.cid, timeout_s=0)
    assert not verdict.passed and "proves nothing" in verdict.undecided


@pytest.mark.asyncio
async def test_should_answer_only_for_addresses_this_scan_was_given():
    provider = FakeProvider(hits=[_hit("someone-elses")])
    session = OOBSession("s", provider=provider)
    verdict = await session.verdict("someone-elses", timeout_s=0)
    assert not verdict.passed and verdict.undecided


@pytest.mark.asyncio
async def test_should_end_the_listener_session_and_issue_nothing_afterwards():
    provider = FakeProvider()
    session = OOBSession("s", provider=provider)
    await session.fresh()
    await session.close()
    assert provider.closed and await session.fresh() is None
    await OOBSession("never-used").close()  # nothing to end
    assert OOBSession("never-used").summary() is None


@pytest.mark.asyncio
async def test_should_see_a_fetch_through_the_real_listener():
    """The listener application itself, in this process: nothing leaves it."""
    from fortknoxx_oob.app import create_app
    from fortknoxx_oob.config import Settings

    settings = Settings(registration_tokens=("reg",), public_base="http://oob.test", domain="oob.example.com")
    app = create_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://oob.test") as http:
        session = OOBSession("s", provider=HTTPOOBProvider("http://oob.test", "reg", client=http))
        attack, control = await session.fresh(), await session.fresh()
        await http.get(attack.url)  # what a vulnerable target would do
        assert (await session.verdict(attack.cid, timeout_s=0)).passed
        assert not (await session.verdict(control.cid, timeout_s=0)).passed
        await session.close()
