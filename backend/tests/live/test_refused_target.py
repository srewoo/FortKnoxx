"""A target that answers but refuses everything has not been tested (review D2)."""

from __future__ import annotations

import httpx
import pytest

from tests.live.app_fixture import USERS, Posts, with_routes
from tests.live.support import database, runs, scan, stored


def _everything(status: int):
    return lambda request: httpx.Response(status, text="no")


def _front_page_then(status: int):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>home</p>")
        return httpx.Response(status, text="no")

    return handler


def _complete() -> str:
    return "COMPLETE"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "handler",
    [
        _everything(429),
        _everything(401),
        _everything(403),
        _everything(404),
        _front_page_then(500),
        _front_page_then(429),
        _front_page_then(401),
        _front_page_then(403),
    ],
    ids=["429", "401", "403", "404", "500-but-front", "429-but-front", "401-but-front", "403-but-front"],
)
async def test_should_not_call_a_refused_scan_completed(handler):
    db = with_routes(database())

    result = await scan(db, handler, enable_access_suite=True, enable_nosql=True, **USERS)

    assert result["status"] in ("partial", "failed")
    assert stored(db)["coverage_ledger"]["scan_completeness"] != _complete()
    assert stored(db)["error_message"]
    assert runs(db)["AccessSuite"]["status"] != "completed"


@pytest.mark.asyncio
async def test_should_say_the_login_was_refused():
    db = with_routes(database())

    await scan(db, _front_page_then(401), enable_access_suite=True, **USERS)

    message = stored(db)["error_message"]
    assert "login" in message and "401" in message


@pytest.mark.asyncio
async def test_should_complete_a_scan_of_an_application_that_protects_its_objects():
    app = Posts()
    db = with_routes(database())

    result = await scan(db, app, enable_access_suite=True, **USERS)

    # Not failed and not "nothing was tested". The access suite lists a check that had no working
    # starting request, and a suite with such a check says partial: that is the only gap allowed here.
    suite = stored(db)["access_suite"]
    gaps = {name: run["status"] for name, run in runs(db).items() if run["status"] != "completed"}
    assert gaps in ({}, {"AccessSuite": "partial"}), stored(db).get("error_message")
    assert result["status"] == ("partial" if gaps else "completed")
    assert bool(gaps) == bool(suite.get("not_run")) and not suite.get("tests_errored")
    assert suite["tests_skipped"] < suite["tests_run"]
    assert not app.objects


@pytest.mark.asyncio
async def test_should_not_call_a_suite_without_one_working_baseline_run(monkeypatch):
    async def suite(db, **kwargs):
        return {"findings": [], "summary": {"tests_run": 9, "tests_skipped": 9, "tests_errored": []}}

    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)
    db = database()

    result = await scan(db, enable_access_suite=True, **USERS)

    assert result["status"] == "partial"
    assert runs(db)["AccessSuite"]["status"] == "not_run"
    assert "nothing was tested" in runs(db)["AccessSuite"]["error"]


_PAGES = "".join(f'<a href="/p{c}">x</a>' for c in "abcdefghijkl")
_API = ["/api/posts?q=1", "/api/orders?q=1", "/api/users?q=1", "/api/a?q=1", "/api/b?q=1"]
_COOKIES = {"auth_config": {"cookie": "s=1"}, "secondary_auth_config": {"cookie": "s=2"}}


def _html(text: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"}, text=text)


def _sent_to_login(location: str):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return _html("<form></form>")
        return httpx.Response(302, headers={"location": location})

    return handler


def _public_pages(api_status: int):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return _html(_PAGES)
        if len(path) == 3 and path.startswith("/p"):
            return _html("<p>x</p>")
        if path.startswith("/api/"):
            return httpx.Response(api_status, text="no")
        return httpx.Response(404)

    return handler


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "location", ["/login", "/users/sign_in?next=%2F", "https://app.example.com/auth/login"]
)
@pytest.mark.parametrize("options", [{**_COOKIES, "enable_nosql": True, "probe_paths": _API}, _COOKIES])
async def test_should_read_a_redirect_to_the_login_page_as_a_refused_login(location, options):
    db = database()

    result = await scan(db, _sent_to_login(location), **options)

    assert result["status"] in ("partial", "failed")
    assert stored(db)["coverage_ledger"]["scan_completeness"] != _complete()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 500])
async def test_should_not_let_public_pages_hide_an_api_that_refused_or_broke(status):
    db = with_routes(database())

    result = await scan(db, _public_pages(status), enable_nosql=True, probe_paths=_API, **USERS)

    assert result["status"] == "partial", stored(db).get("error_message")
    assert str(status) in stored(db)["error_message"]
    assert runs(db)["NoSqlProbe"]["status"] == "partial"


@pytest.mark.asyncio
async def test_should_complete_when_the_api_answers_behind_public_pages():
    db = database()

    result = await scan(db, _public_pages(200), enable_nosql=True, probe_paths=_API, **USERS)

    assert result["status"] == "completed", stored(db).get("error_message")


@pytest.mark.asyncio
async def test_should_complete_when_an_ordinary_redirect_is_followed_by_usable_answers():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return _html('<a href="/old">a</a><a href="/about">b</a>')
        if request.url.path == "/old":
            return httpx.Response(302, headers={"location": "/about"})
        if request.url.path == "/about":
            return _html("<p>about</p>")
        return httpx.Response(404)

    db = database()

    result = await scan(db, handler, auth_config={"cookie": "s=1"})

    assert result["status"] == "completed", stored(db).get("error_message")
