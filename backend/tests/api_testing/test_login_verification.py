"""Each test user ends the scan verified, unverified or failed, and only verified ones are used."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.identities import Identity, parse_recipe
from tests.api_testing.login_apps import (
    BASE,
    IDS,
    PEOPLE,
    ROUTES,
    SiteApp,
    TokenApp,
    client_for,
    form_recipe,  # fmt: skip
    json_recipe,
)


def _user(name: str, recipe: dict) -> dict:
    return {"identity": Identity(name, recipe=parse_recipe(recipe), user_id=IDS.get(name))}


async def _run(app, primary: dict, secondary: dict, routes=ROUTES, **cfg):
    async with client_for(app) as client:
        config = AccessRunConfig(base_url=BASE, routes=routes, primary_auth=primary,
                                 secondary_auth=secondary, **cfg)  # fmt: skip
        return await run_access_tests(config, client)


def _states(result) -> dict[str, str]:
    return {i["name"]: i["login_state"] for i in result["summary"]["identities"]}


def _passwords(app, name: str) -> list[str]:
    return [p for n, p in app.attempts if n == name]


@pytest.mark.asyncio
async def test_correct_passwords_are_verified_and_the_flaw_is_found():
    app = SiteApp(open_notes=True)
    result = await _run(app, _user("ann", form_recipe("ann")), _user("bob", form_recipe("bob")))
    assert _states(result) == {"ann": "verified", "bob": "verified"}
    assert any(f["test_id"].startswith("FK-BL") for f in result["findings"])
    assert all(_passwords(app, n) == [PEOPLE[n]] for n in PEOPLE)  # passive proof: no wrong-password try


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["quiet", "home"])
async def test_a_quiet_wrong_password_is_never_used(wrong):
    app = SiteApp(wrong, open_notes=True)
    result = await _run(app, _user("ann", form_recipe("ann")), _user("bob", form_recipe("bob", "stale")))
    assert _states(result) == {"ann": "verified", "bob": "failed"}
    assert len(_passwords(app, "bob")) <= 2  # the configured one and at most one deliberately wrong one
    skipped = result["summary"]["skipped_tests"]
    assert skipped and all(s["reason"] == "login for bob could not be verified" for s in skipped)
    assert result["summary"]["status"] == "partial" and result["summary"]["warnings"]
    assert not any(
        o["outcome"] == "not_vulnerable" and o["role"] != "anonymous" for o in result["observations"]
    )


NOTHING_PROTECTED = [("GET", "/public")]


@pytest.mark.asyncio
@pytest.mark.parametrize(("production", "opted_in", "state", "wrong_tries"), [
    (False, False, "verified", 1), (True, False, "unverified", 0), (True, True, "verified", 1)])  # fmt: skip
async def test_wrong_password_control(production, opted_in, state, wrong_tries):
    """An app where nothing tells a signed-in user apart: only the wrong-password try can."""

    class Quiet(SiteApp):
        def __call__(self, request):
            if request.url.path in ("/login", "/"):
                return super().__call__(request)
            return httpx.Response(404)

    app = Quiet()
    extra = {"wrong_password_check_on_production": True} if opted_in else {}
    result = await _run(app, _user("ann", form_recipe("ann", **extra)), _user("bob", form_recipe("bob", **extra)),
                        routes=NOTHING_PROTECTED, is_production=production)  # fmt: skip
    assert set(_states(result).values()) == {state}
    assert sum(p != PEOPLE["ann"] for p in _passwords(app, "ann")) == wrong_tries


@pytest.mark.asyncio
async def test_a_lockout_answer_to_the_control_decides_nothing():
    class Quiet(SiteApp):
        def __call__(self, request):
            answer = super().__call__(request)
            return answer if request.url.path in ("/login", "/") else httpx.Response(404)

    class Locking(Quiet):
        def _login(self, request, sid):
            self.locked_after = 0
            if request.method == "POST" and b"password=pw-" not in request.content:
                return httpx.Response(429, html="Too many attempts")
            return super()._login(request, sid)

    result = await _run(Locking(), _user("ann", form_recipe("ann")), _user("bob", form_recipe("bob")),
                        routes=NOTHING_PROTECTED)  # fmt: skip
    assert set(_states(result).values()) == {"unverified"}


@pytest.mark.asyncio
async def test_json_login_with_a_bearer_token():
    routes = [("GET", "/api/me")]
    result = await _run(TokenApp(), _user("ann", json_recipe("ann")), _user("bob", json_recipe("bob", "no")),
                        routes=routes)  # fmt: skip
    assert _states(result) == {"ann": "verified", "bob": "failed"}
    assert "401" in result["summary"]["identities"][1]["reason"]


@pytest.mark.asyncio
async def test_a_token_that_opens_nothing_is_unverified_and_unused():
    result = await _run(TokenApp(), {"bearer_token": "expired"}, {"bearer_token": "tok-bob"},
                        routes=[("GET", "/api/me")])  # fmt: skip
    assert _states(result) == {"primary": "unverified", "secondary": "verified"}
    assert result["summary"]["identities"][0]["reason"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("check", "state"), [
    ({"check_url": f"{BASE}/account", "check_contains": "Signed in as ann"}, "verified"),
    ({"check_url": f"{BASE}/account", "check_contains": "Signed in as zed"}, "failed"),
    ({"check_url": f"{BASE}/"}, "unverified"),  # passes without signing in, so it proves nothing
    ({"verify_login": "off"}, "unverified"),
])  # fmt: skip
async def test_configured_check(check, state):
    result = await _run(
        SiteApp(), _user("ann", form_recipe("ann", **check)), _user("bob", form_recipe("bob"))
    )
    assert _states(result)["ann"] == state


@pytest.mark.asyncio
async def test_passive_mode_never_sends_a_wrong_password():
    app = SiteApp()
    passive = {"verify_login": "passive"}
    result = await _run(app, _user("ann", form_recipe("ann", **passive)),
                        _user("bob", form_recipe("bob", **passive)), routes=NOTHING_PROTECTED)  # fmt: skip
    assert all(p == PEOPLE[n] for n, p in app.attempts)
    assert _states(result) == {"ann": "verified", "bob": "verified"}  # /account is a well-known address
