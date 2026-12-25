"""Every path that uses a test user checks the login first: access grid, GraphQL, retest, agent."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing import scan_access
from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.identities import Identity, parse_recipe
from tests.api.memdb import MemDB
from tests.api_testing.login_apps import BASE, TokenApp, client_for, json_recipe


@pytest.mark.asyncio
async def test_a_dead_admin_token_does_not_hide_function_level_findings():
    def app(request):
        auth, path = request.headers.get("authorization", ""), request.url.path
        known = auth in ("Bearer A", "Bearer B")
        if path == "/api/me":
            return httpx.Response(200, json={"id": auth}) if known else httpx.Response(401, json={})
        if path == "/api/admin/users":
            return httpx.Response(200, json=[{"email": "x"}]) if known else httpx.Response(401, json={})
        return httpx.Response(404)

    found = {}
    for label, admin in (("none", None), ("dead", {"bearer_token": "DEAD"})):
        async with client_for(app) as client:
            config = AccessRunConfig(base_url=BASE, routes=[("GET", "/api/admin/users")], admin_auth=admin,
                                     primary_auth={"bearer_token": "A"}, secondary_auth={"bearer_token": "B"})  # fmt: skip
            out = await run_access_tests(config, client)
        found[label] = sorted((f.get("test_id"), f.get("proof_outcome")) for f in out["findings"])
    assert found["dead"] == found["none"] and ("FK-BL010", "likely") in found["dead"]


def _wrong(name: str) -> dict:
    return {"identity": Identity(name, recipe=parse_recipe(json_recipe(name, "WRONG")))}


@pytest.mark.asyncio
async def test_graphql_tests_need_a_verified_login_and_say_what_was_skipped(monkeypatch):
    from engines.api_testing.checks import graphql_tests

    ran = []

    async def fake(url, **kwargs):
        ran.append(url)
        return []

    monkeypatch.setattr(graphql_tests, "run_graphql_tests", fake)
    report: dict = {}
    async with client_for(TokenApp()) as client:
        found = await scan_access.run_graphql_suite(
            MemDB(), "r", [f"{BASE}/graphql"], client, _wrong("ann"), None, report=report
        )
    assert found == [] and ran == []
    assert report["status"] == "not_run" and report["identities"][0]["login_state"] == "failed"
    assert report["skipped_tests"][0]["reason"] == "login for ann could not be verified"


@pytest.mark.asyncio
async def test_login_states_are_reported_when_no_routes_are_known():
    async with client_for(TokenApp()) as client:
        out = await scan_access.run_access_suite(
            MemDB(), repo_id="r", repo_path=None, scan_id="s", base_url=BASE, http_client=client,
            primary_auth=_wrong("ann"), secondary_auth=_wrong("bob"),
        )  # fmt: skip
    summary = out["summary"]
    assert summary["skipped"] == "no known routes" and summary["status"] == "not_run"
    assert [i["login_state"] for i in summary["identities"]] == ["failed", "failed"]
