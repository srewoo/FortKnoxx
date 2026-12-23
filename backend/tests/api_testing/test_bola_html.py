"""Cross-user reads on a server-rendered app, where the response is HTML, not JSON.

A fake app where every logged-in user can open any user's ``/allocations/{id}``
(NodeGoat's classic flaw), served as HTML that repeats the id but holds nearly
identical data for each user.
"""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests

USERS = {"token-a": "2", "token-b": "3"}
# Two users' pages differ only by the id, so content alone cannot tell them apart.
PAGE = '<html><body><form action="/allocations/{id}"><table><tr><td>Stocks</td><td>30%</td></tr></table></form></body></html>'


def _app(*, checks_owner: bool):
    def handle(request: httpx.Request) -> httpx.Response:
        who = USERS.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        path = request.url.path
        if not path.startswith("/allocations/"):
            return httpx.Response(200, text="<html>dashboard</html>")
        if who is None:
            return httpx.Response(302, headers={"Location": "/login"})  # protected
        asked = path.rsplit("/", 1)[1]
        if checks_owner and asked != who:
            return httpx.Response(403, text="<html>forbidden</html>")
        return httpx.Response(200, text=PAGE.format(id=asked))

    return httpx.MockTransport(handle)


async def _run(app):
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("GET", "/allocations/{userId}")],
        primary_auth={"bearer_token": "token-a", "user_id": "2"},
        secondary_auth={"bearer_token": "token-b", "user_id": "3"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=app) as client:
        return (await run_access_tests(config, client))["findings"]


@pytest.mark.asyncio
async def test_html_idor_is_confirmed_by_the_reflected_id():
    found = await _run(_app(checks_owner=False))
    bola = [f for f in found if f["test_id"] == "FK-BL002"]
    assert bola and all(f["proof_outcome"] == "confirmed" for f in bola)
    assert bola[0]["cwe"] == "CWE-639"


@pytest.mark.asyncio
async def test_an_app_that_checks_the_owner_is_not_flagged():
    assert not [f for f in await _run(_app(checks_owner=True)) if f["test_id"] == "FK-BL002"]


@pytest.mark.asyncio
async def test_a_page_that_is_the_same_for_everyone_is_not_flagged():
    def handle(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("Authorization"):
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200, text="<html><body>the same help text for everyone</body></html>")

    assert not [f for f in await _run(httpx.MockTransport(handle)) if f["test_id"] == "FK-BL002"]


@pytest.mark.asyncio
async def test_should_finish_the_scan_when_a_user_cannot_open_their_own_page():
    """The owner's own read fails (a 500): nothing to compare, nothing to report, and no crash."""

    def handle(request: httpx.Request) -> httpx.Response:
        who = USERS.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if who is None:
            return httpx.Response(200, text="<html>welcome, please sign in</html>")  # passes as a page
        return httpx.Response(500 if who == "2" else 200, text=PAGE.format(id=who))

    assert not [f for f in await _run(httpx.MockTransport(handle)) if f["test_id"] == "FK-BL002"]


@pytest.mark.asyncio
async def test_should_keep_the_other_results_when_one_test_breaks(monkeypatch):
    from engines.api_testing import access_runner

    real, calls = access_runner.run_proof, []

    async def flaky(test):
        calls.append(test)
        if len(calls) == 1:
            raise TypeError("boom")
        return await real(test)

    monkeypatch.setattr(access_runner, "run_proof", flaky)
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("GET", "/allocations/{userId}")],
        primary_auth={"bearer_token": "token-a", "user_id": "2"},
        secondary_auth={"bearer_token": "token-b", "user_id": "3"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=_app(checks_owner=False)) as client:
        result = await access_runner.run_access_tests(config, client)
    assert len(result["summary"]["tests_errored"]) == 1 and result["summary"]["confirmed"] >= 1
