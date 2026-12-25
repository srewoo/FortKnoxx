"""An application that only speaks GraphQL can still prove who is signed in."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing import scan_access
from engines.api_testing.identities import Identity, identity_from_auth_config
from engines.api_testing.login_state import LoginRecord
from tests.api.memdb import MemDB
from tests.api_testing.login_apps import BASE, client_for


def _graphql_only(request):
    if request.url.path != "/graphql" or request.method != "POST":
        return httpx.Response(404)
    query = json.loads(request.content)["query"]
    user = request.headers.get("authorization", "").removeprefix("Bearer ")
    if user and user != "good":
        return httpx.Response(401, json={"errors": [{"message": "bad token"}]})
    if "me" in query and "id" in query:
        return httpx.Response(200, json={"data": {"me": {"id": "1"} if user else None}})
    return httpx.Response(200, json={"data": {"__typename": "Query"}})


async def _run(monkeypatch, token: str, config: dict | None = None):
    from engines.api_testing.checks import graphql_tests

    ran: list[str] = []

    async def fake(url, **kwargs):
        ran.append(kwargs["a"].identity.name)
        return []

    monkeypatch.setattr(graphql_tests, "run_graphql_tests", fake)
    report: dict = {}
    async with client_for(_graphql_only) as client:
        await scan_access.run_graphql_suite(
            MemDB(), "r", [f"{BASE}/graphql"], client, config or {"bearer_token": token}, None, report=report
        )
    return ran, report


@pytest.mark.asyncio
async def test_a_valid_token_on_a_graphql_only_application_is_verified(monkeypatch):
    ran, report = await _run(monkeypatch, "good")
    assert ran == ["primary"] and "status" not in report, report


@pytest.mark.asyncio
async def test_a_bad_token_on_a_graphql_only_application_is_not(monkeypatch):
    ran, report = await _run(monkeypatch, "stale")
    assert ran == [] and report["status"] == "not_run"


@pytest.mark.asyncio
async def test_an_earlier_undecided_check_does_not_stop_the_graphql_one(monkeypatch):
    config = {"bearer_token": "good", "login_record": LoginRecord().decide("unverified", "no GET route")}
    assert identity_from_auth_config("primary", config).login is config["login_record"]
    ran, _ = await _run(monkeypatch, "good", config)
    assert ran == ["primary"] and isinstance(Identity("x").login, LoginRecord)
