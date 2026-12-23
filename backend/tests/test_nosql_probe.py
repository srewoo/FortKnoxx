"""NoSQL injection probe: filter bypass, $where error, auth bypass, baselines."""

from __future__ import annotations

import socket
from urllib.parse import unquote

import httpx
import pytest

from engines.specialized.nosql_probe import NoSqlProbe


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


async def _probe(handler, **kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await NoSqlProbe().probe("https://app.example.com", http_client=client, **kw)


@pytest.mark.asyncio
async def test_should_flag_filter_bypass_when_operator_returns_more_rows():
    def handler(request: httpx.Request) -> httpx.Response:
        q = unquote(request.url.query.decode())
        if "userId[$ne]" in q or "userId[$gt]" in q or "userId[$regex]" in q:
            return httpx.Response(200, json=[{"x": i} for i in range(50)])  # all rows
        return httpx.Response(200, json=[{"x": 1}])  # honest: one row
    findings = await _probe(handler, get_endpoints=["/rest/orders?userId=5"])
    assert any(f["type"] == "NoSQL Injection" and "bypass" in f["title"] for f in findings)


@pytest.mark.asyncio
async def test_should_flag_where_operator_error():
    def handler(request: httpx.Request) -> httpx.Response:
        if "[$where]" in unquote(request.url.query.decode()):
            return httpx.Response(500, text="query evaluation failed")
        return httpx.Response(200, json=[{"x": 1}])
    findings = await _probe(handler, get_endpoints=["/rest/orders?userId=5"])
    assert any("$where" in f["title"] for f in findings)


@pytest.mark.asyncio
async def test_should_flag_login_auth_bypass():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login" and request.method == "POST":
            body = request.content.decode()
            if "$ne" in body:
                return httpx.Response(200, json={"authentication": {"token": "abc"}})
            return httpx.Response(401, text="invalid")
        return httpx.Response(404)
    findings = await _probe(handler, login_paths=["/rest/user/login"])
    assert any("authentication bypass" in f["title"] for f in findings)


@pytest.mark.asyncio
async def test_should_not_flag_when_operator_changes_nothing():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"x": 1}])  # identical regardless of input
    findings = await _probe(
        handler, get_endpoints=["/rest/orders?userId=5"], login_paths=["/rest/user/login"])
    assert findings == []


@pytest.mark.asyncio
async def test_should_skip_endpoints_without_query_params():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json=[{"x": 1}])
    findings = await _probe(handler, get_endpoints=["/rest/products"])
    assert findings == []
    assert len(calls) <= 1  # a single baseline fetch at most, no operator mutations


@pytest.mark.asyncio
async def test_should_try_a_plainer_value_when_the_given_one_finds_nothing():
    """Some apps answer "no results" with a 500: that is not a reason to skip the parameter."""

    def handler(request: httpx.Request) -> httpx.Response:
        q = unquote(request.url.query.decode())
        if "[$where]" in q or q == "threshold=1":
            return httpx.Response(500, text="No allocations found")
        return httpx.Response(200, json=[{"x": 1}])

    findings = await _probe(handler, get_endpoints=["/allocations/2?threshold=1"])
    assert any("$where" in f["title"] for f in findings)


@pytest.mark.asyncio
async def test_should_skip_a_parameter_that_fails_whatever_it_is_given():
    findings = await _probe(lambda request: httpx.Response(500), get_endpoints=["/broken?x=1"])
    assert findings == []
