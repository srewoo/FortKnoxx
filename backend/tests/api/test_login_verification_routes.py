"""The saved-user login and "Try login" say what really happened."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import identities as identity_routes
from engines.api_testing.credential_store import FernetCipher
from engines.api_testing.identity_store import create_identity
from services import live_identities
from tests.api.memdb import MemDB
from tests.api_testing.login_apps import BASE, SiteApp, client_for, form_recipe


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    db, site = MemDB(), SiteApp("quiet")
    db.repositories.docs.append({"id": "repo-1", "target_url": BASE})
    for module in (identity_routes, live_identities):
        monkeypatch.setattr(module, "build_client", lambda policy: client_for(site))
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(identity_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    return TestClient(app), db, site


def _try(client, recipe) -> dict:
    made = client.post("/api/repositories/repo-1/identities", json={"name": "ann", "recipe": recipe})
    assert made.status_code == 201, made.text
    return client.post(f"/api/repositories/repo-1/identities/{made.json()['id']}/test").json()


def test_try_login_reports_a_quiet_wrong_password_as_failed(env):
    answer = _try(env[0], form_recipe("ann", "stale-secret"))
    assert (answer["ok"], answer["login_state"]) == (False, "failed")
    assert "password" in answer["error"] and "stale-secret" not in str(answer)


def test_try_login_reports_a_proven_login(env):
    answer = _try(env[0], form_recipe("ann"))
    assert (answer["ok"], answer["login_state"]) == (True, "verified")
    assert answer["cookies"] == ["sid"]


def test_try_login_is_not_ok_when_nothing_could_be_proven(env):
    answer = _try(env[0], form_recipe("ann", verify_login="off"))
    assert (answer["ok"], answer["login_state"]) == (False, "unverified")
    assert answer["error"] == answer["reason"]


def test_a_check_url_on_another_host_is_refused(env):
    recipe = form_recipe("ann", check_url="https://elsewhere.test/x")
    made = env[0].post("/api/repositories/repo-1/identities", json={"name": "ann", "recipe": recipe})
    assert made.status_code == 422


@pytest.mark.asyncio
async def test_a_live_scan_stops_when_the_login_check_fails(env):
    _, db, _ = env
    check = {"check_url": f"{BASE}/account", "check_contains": "Signed in as somebody else"}
    for name in ("ann", "bob"):
        await create_identity(db, "repo-1", name=name, role="user", user_id=None, cipher=FernetCipher(),
                              recipe=form_recipe(name, **check))  # fmt: skip
    with pytest.raises(live_identities.LiveIdentityError, match="ann could not log in.*check"):
        await live_identities.log_in(db, {"id": "repo-1"}, BASE)


@pytest.mark.asyncio
async def test_a_wrong_password_is_tried_once_and_not_repeated_when_the_session_drops():
    from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
    from engines.api_testing.login_state import SessionUnavailable
    from engines.api_testing.verify_login import VerifyContext, verify

    site = SiteApp()
    async with client_for(site) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(form_recipe("ann"))), client)
        await verify(session, VerifyContext(BASE, [("GET", "/account")]))
        site.drop_after, site.relogin_refused, before = 1, True, len(site.attempts)
        with pytest.raises(SessionUnavailable):
            for _ in range(3):
                await session.send(Exchange("GET", f"{BASE}/account"))
    assert len(site.attempts) == before + 1  # repeating a refused password locks accounts


@pytest.mark.asyncio
async def test_graphql_checks_skip_a_user_who_was_not_signed_in(monkeypatch):
    from engines.api_testing import scan_access
    from engines.api_testing.login_state import LoginRecord

    seen = []

    async def run(url, *, a, b, anon, is_production):
        seen.append((a.identity.name, b))
        return []

    monkeypatch.setattr("engines.api_testing.checks.graphql_tests.run_graphql_tests", run)
    bad = {"bearer_token": "x", "login_record": LoginRecord().decide("failed", "no")}
    good = {"bearer_token": "a", "login_record": LoginRecord().decide("verified", "yes")}
    db = MemDB()
    await scan_access.run_graphql_suite(db, "r", [f"{BASE}/graphql"], None, good, bad)
    await scan_access.run_graphql_suite(db, "r", [f"{BASE}/graphql"], None, bad, good)
    assert seen == [("primary", None)]


@pytest.mark.asyncio
async def test_a_login_page_at_the_root_does_not_make_every_redirect_a_refusal():
    import httpx

    from engines.api_testing.identities import parse_recipe
    from engines.api_testing.recipes import login

    def app(request):
        return httpx.Response(302, headers={"Location": "/", "Set-Cookie": "sid=1"})

    async with client_for(app) as client:
        recipe = parse_recipe({**form_recipe("ann"), "login_url": f"{BASE}/"})
        assert (await login(recipe, client)).cookies == {"sid": "1"}


@pytest.mark.asyncio
async def test_a_page_answered_to_a_json_login_is_not_a_cookie_session():
    import httpx

    from engines.api_testing.identities import parse_recipe
    from engines.api_testing.recipes import LoginFailed, login
    from tests.api_testing.login_apps import json_recipe

    def app(_request):
        return httpx.Response(200, html="<p>Invalid</p>", headers={"Set-Cookie": "sid=anon"})

    async with client_for(app) as client:
        with pytest.raises(LoginFailed, match="not JSON"):
            await login(parse_recipe(json_recipe("ann")), client)
