"""A DNS lookup is not a fetch, and a dropped callback is not "no callback"."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

from engines.api_testing.egress import METADATA_IPS
from engines.api_testing.oob import HTTPOOBProvider, Interaction, wait_for_callback, wait_for_hit

OOB_SRC = Path(__file__).resolve().parents[2] / "apps" / "oob-server" / "src"
if str(OOB_SRC) not in sys.path:
    sys.path.insert(0, str(OOB_SRC))

from fortknoxx_oob.app import create_app  # noqa: E402
from fortknoxx_oob.config import METADATA_IPS as SERVER_METADATA_IPS  # noqa: E402
from fortknoxx_oob.config import Settings  # noqa: E402

CID = "a" * 32


def _hit(via: str) -> Interaction:
    return Interaction(
        cid=CID, ts=1.0, method="A" if via == "dns" else "GET", path="x", remote_addr="9.9.9.9", via=via
    )


class _Arriving:
    """Each poll returns the next list; the last one repeats."""

    def __init__(self, *polls: list[Interaction]) -> None:
        self._polls = list(polls)

    async def interactions(self, cid: str) -> list[Interaction]:
        return self._polls.pop(0) if len(self._polls) > 1 else self._polls[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["path", "host"])
async def test_should_keep_polling_past_a_dns_hit_until_the_fetch_arrives(via):
    provider = _Arriving([_hit("dns")], [_hit("dns")], [_hit("dns"), _hit(via)])
    hit = await wait_for_hit(provider, CID, timeout_s=2.0, poll_s=0.01)
    assert hit is not None and hit.via == via


@pytest.mark.asyncio
async def test_should_report_a_dns_only_callback_apart_from_a_fetch():
    provider = _Arriving([_hit("dns")])
    assert await wait_for_hit(provider, CID, timeout_s=0.05, poll_s=0.01) is None
    result = await wait_for_callback(provider, CID, timeout_s=0.05, poll_s=0.01)
    assert result.hit is None and result.dns is not None
    assert "looked up" in result.undecided


@pytest.mark.asyncio
async def test_should_say_nothing_is_undecided_when_nothing_arrived_and_nothing_was_lost():
    result = await wait_for_callback(_Arriving([]), CID, timeout_s=0.02, poll_s=0.01)
    assert (result.hit, result.dns, result.undecided) == (None, None, None)


async def _against_real_app(settings: Settings, act) -> None:
    app = create_app(settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://oob.test"
    ) as client:
        provider = HTTPOOBProvider("http://oob.test", "tok", client=client)
        await act(provider, client, await provider.new_payload())


@pytest.mark.asyncio
async def test_should_not_read_dropped_callbacks_as_no_callback():
    settings = Settings(
        registration_tokens=("tok",), public_base="http://oob.test", cid_burst=0, cid_rate_per_s=0.0
    )

    async def act(provider, client, payload):
        await client.get(f"/i/{payload.cid}")
        result = await wait_for_callback(provider, payload.cid, timeout_s=0.05, poll_s=0.01)
        assert result.hit is None and result.dropped == 1
        assert "discarded" in result.undecided

    await _against_real_app(settings, act)


@pytest.mark.asyncio
async def test_should_learn_that_targets_cannot_reach_a_loopback_payload_address():
    settings = Settings(registration_tokens=("tok",), public_base="http://127.0.0.1:8080")

    async def act(provider, client, payload):
        result = await wait_for_callback(provider, payload.cid, timeout_s=0.02, poll_s=0.01)
        assert "loopback" in result.undecided
        assert provider.warnings

    await _against_real_app(settings, act)


def test_listener_refuses_the_same_metadata_addresses_as_the_scanner():
    assert set(SERVER_METADATA_IPS) == METADATA_IPS
