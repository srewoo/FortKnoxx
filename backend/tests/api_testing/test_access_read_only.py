"""On a production target the access suite reads, unless an approval names the write step."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests

ROUTES = [("GET", "/api/things"), ("GET", "/api/things/{id}"), ("POST", "/api/things"), ("PUT", "/api/things/{id}"),
          ("DELETE", "/api/things/{id}")]  # fmt: skip


async def _methods(**config) -> set[str]:
    seen: set[str] = set()
    things: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        """An ordinary application: it lists what it holds, so a new object can be told from an old one."""
        if (
            "authorization" not in request.headers
        ):  # visitors are refused, so the test users' logins can be shown
            return httpx.Response(401, json={"error": "login required"})
        seen.add(request.method)
        rid = request.url.path.removeprefix("/api/things").strip("/")
        if request.method == "POST":
            rid = f"t{len(things) + len(seen) + 1}{len(things)}"
            things[rid] = {"id": rid, **json.loads(request.content or b"{}")}
            return httpx.Response(201, json=things[rid])
        if not rid:
            return httpx.Response(200, json=list(things.values()))
        if rid not in things:
            return httpx.Response(404, json={})
        if request.method == "DELETE":
            return httpx.Response(200, json=things.pop(rid))
        if request.method == "PUT":
            things[rid] = {**things[rid], **json.loads(request.content or b"{}")}
        return httpx.Response(200, json=things[rid])

    cfg = AccessRunConfig(base_url="http://app.test", routes=ROUTES, primary_auth={"bearer_token": "a"},
                          secondary_auth={"bearer_token": "b"}, **config)  # fmt: skip
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await run_access_tests(cfg, client)
    return seen


@pytest.mark.asyncio
async def test_should_only_read_on_production():
    assert await _methods(is_production=True) == {"GET"}


@pytest.mark.asyncio
async def test_should_run_the_cross_user_writes_on_production_when_approved():
    assert {"PUT", "DELETE"} <= await _methods(is_production=True, production_writes=True)


@pytest.mark.asyncio
async def test_should_write_on_staging():
    assert {"POST", "PUT", "DELETE"} <= await _methods()
