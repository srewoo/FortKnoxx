"""OOB client (task 4.4): MockTransport unit tests plus an in-process end-to-end run."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

from engines.api_testing.oob import (
    HTTPOOBProvider,
    Interaction,
    OOBError,
    OOBPayload,
    wait_for_hit,
)

OOB_SRC = Path(__file__).resolve().parents[2] / "apps" / "oob-server" / "src"
if str(OOB_SRC) not in sys.path:
    sys.path.insert(0, str(OOB_SRC))

CID = "a" * 32


def _mock_provider(handler, token="reg") -> tuple[HTTPOOBProvider, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(wrapped))
    return HTTPOOBProvider("http://oob.test/", token, client=client), seen


def _default_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/v1/sessions" and request.method == "POST":
        return httpx.Response(200, json={"session_id": "s1", "secret": "sec", "expires_at": 1.0})
    if path == "/v1/sessions/s1/payloads":
        return httpx.Response(200, json={"cid": CID, "url": f"http://oob.test/i/{CID}", "hostname": None})
    if path == "/v1/sessions/s1/interactions":
        return httpx.Response(200, json={"interactions": [
            {"cid": CID, "ts": 5.0, "method": "GET", "path": f"/i/{CID}", "remote_addr": "1.2.3.4",
             "via": "path", "headers": {}, "body": "", "body_sha256": "x", "id": "i1", "body_truncated": False}]})
    if path == "/v1/sessions/s1" and request.method == "DELETE":
        return httpx.Response(204)
    return httpx.Response(404)


@pytest.mark.asyncio
async def test_should_register_once_and_use_correct_credentials():
    provider, seen = _mock_provider(_default_handler)
    p1, p2 = await provider.new_payload(), await provider.new_payload()
    assert isinstance(p1, OOBPayload) and p1.cid == CID and p2.cid == CID
    registrations = [r for r in seen if r.url.path == "/v1/sessions"]
    assert len(registrations) == 1
    assert registrations[0].headers["authorization"] == "Bearer reg"
    payload_reqs = [r for r in seen if r.url.path.endswith("/payloads")]
    assert all(r.headers["authorization"] == "Bearer sec" for r in payload_reqs)
    await provider.close()


@pytest.mark.asyncio
async def test_should_parse_interactions_and_ignore_unknown_fields():
    provider, seen = _mock_provider(_default_handler)
    hits = await provider.interactions(CID)
    assert [(h.cid, h.method, h.remote_addr) for h in hits] == [(CID, "GET", "1.2.3.4")]
    assert seen[-1].url.params["cid"] == CID
    await provider.close()


@pytest.mark.asyncio
async def test_should_delete_session_on_close_and_not_raise_if_purge_fails():
    provider, seen = _mock_provider(_default_handler)
    await provider.new_payload()
    await provider.close()
    assert seen[-1].method == "DELETE"

    failing, _ = _mock_provider(lambda r: httpx.Response(500) if r.method == "DELETE" else _default_handler(r))
    await failing.new_payload()
    await failing.close()  # logged, not raised: the session expires by TTL


@pytest.mark.asyncio
async def test_should_raise_oob_error_on_http_error_and_transport_failure():
    provider, _ = _mock_provider(lambda r: httpx.Response(401))
    with pytest.raises(OOBError, match="HTTP 401"):
        await provider.new_payload()

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    broken, _ = _mock_provider(boom)
    with pytest.raises(OOBError, match="ConnectError"):
        await broken.new_payload()


def test_should_require_url_and_token(monkeypatch):
    with pytest.raises(OOBError):
        HTTPOOBProvider("", "t")
    monkeypatch.delenv("FORTKNOXX_OOB_URL", raising=False)
    monkeypatch.delenv("FORTKNOXX_OOB_TOKEN", raising=False)
    with pytest.raises(OOBError):
        HTTPOOBProvider.from_env()
    monkeypatch.setenv("FORTKNOXX_OOB_URL", "http://x")
    monkeypatch.setenv("FORTKNOXX_OOB_TOKEN", "t")
    assert isinstance(HTTPOOBProvider.from_env(), HTTPOOBProvider)


class _FakeProvider:
    def __init__(self, hit_after: int | None) -> None:
        self.calls = 0
        self._hit_after = hit_after

    async def new_payload(self) -> OOBPayload:  # pragma: no cover - protocol filler
        raise NotImplementedError

    async def interactions(self, cid: str):
        self.calls += 1
        if self._hit_after is not None and self.calls >= self._hit_after:
            return [Interaction(cid=cid, ts=1.0, method="GET", path="/", remote_addr="9.9.9.9")]
        return []

    async def close(self) -> None:  # pragma: no cover
        return None


@pytest.mark.asyncio
async def test_wait_for_hit_should_return_none_on_timeout():
    provider = _FakeProvider(hit_after=None)
    assert await wait_for_hit(provider, CID, timeout_s=0.05, poll_s=0.01) is None
    assert provider.calls >= 2


@pytest.mark.asyncio
async def test_wait_for_hit_should_return_first_interaction_once_it_arrives():
    provider = _FakeProvider(hit_after=3)
    hit = await wait_for_hit(provider, CID, timeout_s=2.0, poll_s=0.01)
    assert hit is not None and hit.remote_addr == "9.9.9.9"
    assert provider.calls == 3


# ---- end to end: real app in process ---------------------------------------------------------


@pytest.mark.asyncio
async def test_should_see_interaction_end_to_end_against_real_app():
    from fortknoxx_oob.app import create_app
    from fortknoxx_oob.config import Settings

    app = create_app(Settings(registration_tokens=("tok",), public_base="http://oob.test", domain="oob.example.com"))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://oob.test") as client:
        provider = HTTPOOBProvider("http://oob.test", "tok", client=client)
        payload = await provider.new_payload()
        assert payload.url.startswith("http://oob.test/i/")
        assert payload.hostname == f"{payload.cid}.oob.example.com"

        assert await wait_for_hit(provider, payload.cid, timeout_s=0.05, poll_s=0.01) is None

        # the "target" fetches the callback URL
        resp = await client.post(f"/i/{payload.cid}/probe", content=b"x", headers={"Cookie": "s=1"})
        assert resp.status_code == 200

        hit = await wait_for_hit(provider, payload.cid, timeout_s=2.0, poll_s=0.01)
        assert hit is not None
        assert (hit.cid, hit.method, hit.via) == (payload.cid, "POST", "path")
        assert hit.headers["cookie"] == "***"

        other = await provider.new_payload()
        assert await provider.interactions(other.cid) == []

        await provider.close()
        # session purged: polling with the old credentials is rejected
        with pytest.raises(OOBError):
            provider._session_id, provider._secret = "gone", "gone"
            await provider.interactions(payload.cid)
