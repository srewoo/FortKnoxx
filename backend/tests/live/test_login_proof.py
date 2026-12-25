"""A login that does not work is seen without help from options, and costs no earlier finding (review D2)."""

from __future__ import annotations

import httpx
import pytest

from tests.live.support import database, runs, scan, stored

_PAGES = "".join(f'<a href="/p{c}">x</a>' for c in "abcdefghijkl")
_USERS = {"auth_config": {"bearer_token": "token-a"}, "secondary_auth_config": {"bearer_token": "token-b"}}
_COOKIES = {"auth_config": {"cookie": "s=1"}, "secondary_auth_config": {"cookie": "s=2"}}
_NAMES = ["posts", "orders", "carts", "items", "notes"]


def _html(text: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, text=text)


def _spa(api, names=_NAMES):
    """Public pages and a script that names the API; ``api`` answers everything under /api."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return _html(_PAGES + '<script src="/app.js"></script>')
        if path == "/app.js":
            script = "".join(f'fetch("/api/{n}");' for n in names)
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text=script)
        if len(path) == 3 and path.startswith("/p"):
            return _html("<p>x</p>")
        if path.startswith("/api/"):
            return api(request)
        return httpx.Response(404)

    return handler


def _signed(request: httpx.Request) -> bool:
    return "authorization" in request.headers or "cookie" in request.headers


def _status(code: int):
    return lambda request: httpx.Response(code, text="no")


def _redirect(location: str):
    return lambda request: httpx.Response(302, headers={"location": location})


def _guarded(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True}) if _signed(request) else httpx.Response(401)


def _first_attempt(db):
    row = {"id": "first", "scan_id": "s1", "repo_id": "r1", "title": "Attempt 1", "fingerprint": "ff"}
    db.vulnerabilities.docs.append(row)


def _kept(db) -> bool:
    return any(f["id"] == "first" for f in db.vulnerabilities.docs)


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [1, 5, 30])
@pytest.mark.parametrize("extra", [{}, {"enable_nosql": True}])
async def test_should_see_a_refused_login_on_harvested_routes(count, extra):
    db = database()
    names = [f"res{i}" for i in range(count)]

    result = await scan(db, _spa(_status(401), names), **_USERS, **extra)

    assert result["status"] == "partial", stored(db).get("error_message")
    assert "login" in stored(db)["error_message"] and "401" in stored(db)["error_message"]
    assert runs(db)["MultiRoleProber"]["status"] == "partial"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "location",
    [
        "/",
        "/?next=%2F",
        "/#/login",
        "/authorize?client_id=x",
        "https://idp.example.net/oauth2/v1/authorize",
        "/session/expired",
        "/welcome",
    ],
)
async def test_should_see_a_login_refused_by_any_redirect_out_of_the_api(location):
    db = database()

    result = await scan(db, _spa(_redirect(location)), **_COOKIES)

    assert result["status"] == "partial", stored(db).get("error_message")


@pytest.mark.asyncio
@pytest.mark.parametrize("location", ["/authorize", "/session/expired", "/"])
async def test_should_not_complete_when_everything_redirects_away(location):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": location})

    db = database()

    result = await scan(db, handler, enable_nosql=True, probe_paths=["/api/posts?q=1"], **_COOKIES)

    assert result["status"] in ("partial", "failed")


@pytest.mark.asyncio
async def test_should_see_a_login_that_stops_working_during_the_scan():
    answered = []

    def expiring(request: httpx.Request) -> httpx.Response:
        if _signed(request) and len(answered) < 2:
            answered.append(1)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401)

    db = database()

    result = await scan(db, _spa(expiring), **_USERS)

    assert result["status"] == "partial", stored(db).get("error_message")


@pytest.mark.asyncio
async def test_should_name_the_second_user_when_only_that_login_is_refused():
    def one_good(request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") == "Bearer token-a":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401)

    db = database()

    result = await scan(db, _spa(one_good), **_USERS)

    assert result["status"] == "partial"
    assert "second test user" in stored(db)["error_message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("api", [_status(401), _redirect("https://idp.example.net/authorize")])
async def test_should_keep_earlier_findings_when_the_login_is_expired_on_the_second_attempt(api):
    db = database()
    _first_attempt(db)

    await scan(db, _spa(api), **_USERS)

    assert _kept(db)


@pytest.mark.asyncio
async def test_should_keep_earlier_findings_when_nothing_could_show_the_login_works():
    db = database()
    _first_attempt(db)

    result = await scan(db, _spa(_status(200)), **_USERS)

    assert result["status"] == "completed", stored(db).get("error_message")
    assert _kept(db)
    assert any("login" in w for w in stored(db)["warnings"])


@pytest.mark.asyncio
async def test_should_drop_earlier_findings_once_the_login_was_shown_to_work():
    db = database()
    _first_attempt(db)

    result = await scan(db, _spa(_guarded), **_USERS)

    assert result["status"] == "completed", stored(db).get("error_message")
    assert not _kept(db)


@pytest.mark.asyncio
async def test_should_not_blame_the_login_for_routes_the_user_may_not_use():
    def api(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/api/admin"):
            return httpx.Response(403)
        return _guarded(request)

    db = database()
    admin = [f"/api/admin/{c}" for c in "abcdefgh"]

    result = await scan(db, _spa(api), probe_paths=admin, **_USERS)

    assert result["status"] == "completed", stored(db).get("error_message")


@pytest.mark.asyncio
async def test_should_say_permission_and_not_login_when_every_answer_is_403():
    db = database()

    result = await scan(db, _spa(_status(403)), **_USERS)

    assert result["status"] == "partial"
    assert "may not use" in stored(db)["error_message"]
