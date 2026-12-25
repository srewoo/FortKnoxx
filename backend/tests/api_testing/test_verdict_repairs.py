"""Verdicts that must not be wrong: shared content, look-alike profiles, untested routes, guessed ids."""

from __future__ import annotations

import itertools

import httpx
import pytest

from engines.api_testing.context import ContextEngine
from engines.api_testing.identities import identity_from_auth_config
from engines.api_testing.privacy import personal_data
from tests.api_testing.board_app import ADMIN, CRUD, ITEM, Board, cell, confirmed, run

READS = {"FK-BL001", "FK-BL012"}
USER_ROUTE = [("GET", "/api/users/{id}")]
_PREFS = {f"pref_{i}": "the usual default setting for everyone" for i in range(30)}


def _profiles(*, checks_owner: bool, extra=None):
    stamp = itertools.count(1000)

    def handle(request: httpx.Request) -> httpx.Response:
        who = {"Bearer tA": "1", "Bearer tB": "2"}.get(request.headers.get("Authorization", ""))
        if who is None:
            return httpx.Response(401, json={"error": "sign in"})
        asked = request.url.path.rsplit("/", 1)[1]
        if checks_owner and asked != who:
            asked = who  # hands the reader their own record
        record = {"nickname": "al" if asked == "1" else "bo", "email": f"u{asked}@x.test", **(extra or {})}
        return httpx.Response(200, json={**_PREFS, **record, "request_id": f"r{next(stamp)}"})

    return handle


def test_should_not_call_a_read_of_a_look_alike_profile_denied():
    result = run(_profiles(checks_owner=False), USER_ROUTE, is_production=True)
    assert "FK-BL002" in confirmed(result)
    assert cell(result, "GET /api/users/{id}") == "allowed"


def test_should_still_call_it_denied_when_the_reader_only_ever_gets_their_own():
    result = run(_profiles(checks_owner=True), USER_ROUTE, is_production=True)
    assert not confirmed(result)
    assert cell(result, "GET /api/users/{id}") == "denied"


def test_should_leave_a_page_like_the_owners_and_the_readers_undecided():
    filler = "<p>the same long settings text for every user of this application</p>" * 30

    def handle(request: httpx.Request) -> httpx.Response:
        who = {"Bearer tA": "1", "Bearer tB": "2"}.get(request.headers.get("Authorization", ""))
        if who is None:
            return httpx.Response(401, text="<html>sign in</html>")
        asked = request.url.path.rsplit("/", 1)[1]
        name = {"1": "alexandra margaret worthington of the north", "2": "bo"}[asked]
        nonce = "x" if who == asked else "y"
        return httpx.Response(200, html=f"<html><body>{filler}<b>{name}</b><i>{nonce}</i></body></html>")

    result = run(handle, USER_ROUTE, is_production=True)
    assert cell(result, "GET /api/users/{id}") != "denied"


class Feed(Board):
    """A public feed that shows everyone's posts with the text cut short."""

    def __init__(self, shape, **kwargs):
        super().__init__(**kwargs)
        self.shape = shape

    def __call__(self, request):
        if request.url.path == "/api/feed":
            return httpx.Response(200, json=[self.shape(r) for r in self.records.values()])
        return super().__call__(request)


@pytest.mark.parametrize(
    "shape",
    [
        lambda r: {**r, "text": r["text"][:9] + "..."},
        lambda r: {"id": r["id"], "authorId": r["authorId"], "preview": r["text"][:5]},
        lambda r: {"id": r["id"], "author": {"id": r["authorId"], "name": "x"}, "text": r["text"][:9] + "…"},
        lambda r: {"postId": r["id"], "text": r["text"]},
        lambda r: {"post_id": r["id"], "text": r["text"]},
        lambda r: {"id": r["id"], "text": r["text"][:5] + "..."},
        lambda r: {"id": r["id"], "text": r["text"].upper()},
    ],
    ids=["truncated", "renamed", "nested-author", "postId", "post_id", "cut-short", "upper-cased"],
)
def test_should_not_confirm_a_post_the_feed_shows_to_everyone_in_part(shape):
    result = run(Feed(shape, leaks=True), [*CRUD, ("GET", "/api/feed")], seed_canaries=False)
    assert not confirmed(result) & READS


def test_should_still_confirm_beside_a_feed_that_only_refers_to_the_post():
    """A comment on a post names it; that does not show the post itself to anyone."""
    result = run(
        Feed(lambda r: {"id": "c" + r["id"], "postId": r["id"], "text": "nice one"}, leaks=True),
        [*CRUD, ("GET", "/api/feed")],
        seed_canaries=False,
    )
    assert "FK-BL001" in confirmed(result)


@pytest.mark.parametrize("flag", [{"published": True}, {"status": "published"}])
def test_should_not_confirm_a_record_that_calls_itself_published(flag):
    class Published(Board):
        def _view(self, record):
            return {**record, **flag}

    result = run(Published(leaks=True), CRUD)
    assert not confirmed(result) & READS


@pytest.mark.asyncio
async def test_should_keep_testing_a_protected_page_that_only_mentions_graphiql(monkeypatch):
    from engines.specialized import multi_role_probe
    from engines.specialized.multi_role_probe import MultiRoleProber

    monkeypatch.setattr(multi_role_probe, "validate_target_url", lambda url, **_: url)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin/report":
            page = "<html><title>Report</title><a href='/graphiql'>GraphiQL</a> secret totals</html>"
            return httpx.Response(200, html=page)
        return httpx.Response(404, json={"error": "no"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        found = await MultiRoleProber(allow_private=True).probe(
            "http://app.test",
            paths=["/admin/report"],
            primary_auth={"bearer_token": "tA"},
            http_client=client,
        )
    assert [f["severity"] for f in found] == ["high"] and found[0]["replay"]["kind"] == "declared_anon"


@pytest.mark.parametrize(
    "extra",
    [
        {"emailVerified": True},
        {"headphones": "over-ear"},
        {"wallet_address": "0xabc"},
        {"phone_verified": False},
    ],
)
def test_should_not_take_a_public_profile_for_personal_data(extra):
    assert not personal_data({"id": "1", "displayName": "al", **extra})


@pytest.mark.parametrize(
    "key",
    ["email", "userEmail", "e_mail", "phoneNumber", "phone_number", "homeAddress", "date_of_birth",
     "account_number", "accountNo", "api_key", "APIKey", "national_id", "creditCard", "totp_secret"],
)  # fmt: skip
def test_should_still_see_personal_data(key):
    assert personal_data({"profile": [{key: "value"}]})


def test_should_not_confirm_a_record_that_calls_itself_public():
    class Public(Board):
        def _view(self, record):
            return {**record, "visibility": "public"}

    result = run(Public(leaks=True), CRUD)
    assert not confirmed(result) & READS


@pytest.mark.parametrize("listing", [None, "/api/me/posts"])
def test_should_say_an_id_route_was_not_tested_when_no_object_of_a_user_is_known(listing):
    class Unknown(Board):
        def _view(self, record):
            return {**record, "owner_id": "u-" + self.owners[record["id"]] * 4}

        def __call__(self, request):
            if listing and request.url.path == listing:
                user = {"Bearer tA": "1", "Bearer tB": "2"}.get(request.headers.get("Authorization", ""))
                return httpx.Response(
                    200, json=[self._view(r) for i, r in self.records.items() if self.owners[i] == user]
                )
            return super().__call__(request)

    routes = [ITEM, *([("GET", listing)] if listing else [])]
    opaque = {"primary_auth": {"bearer_token": "tA"}, "secondary_auth": {"bearer_token": "tB"}}
    result = run(Unknown(leaks=True, owner_key=None), routes, is_production=True, **opaque)
    entry = [e for e in result["summary"]["not_run"] if e["target"] == "/api/posts/{id}"]
    assert entry and "no object of a test user is known" in entry[0]["reason"]
    assert result["summary"]["status"] == "partial" and result["summary"]["reason"]


def _self(engine, identity, path, body):
    engine.observe(identity, "GET", path, path, 200, body)


@pytest.mark.parametrize("path", ["/account", "/dashboard"])
def test_should_not_take_an_account_or_widget_id_for_the_users_id(path):
    engine = ContextEngine()
    engine.add_id("primary", "abe", 4)
    _self(engine, "primary", path, '{"id": "ACC-100"}')
    assert engine.user_id("primary") == "abe"


def test_should_take_a_profile_id_that_comes_with_the_users_own_email():
    engine = ContextEngine()
    engine.add_self("primary", "a@x.test")
    _self(engine, "primary", "/profile", '{"id": "7", "email": "a@x.test"}')
    assert engine.user_id("primary") == "7"
    _self(engine, "secondary", "/profile", '{"id": "8", "username": "bo"}')
    assert engine.user_id("secondary") == "8"


def test_should_not_know_an_id_two_users_both_resolve_to():
    engine = ContextEngine()
    engine.add_id("primary", "widget-1", 3)
    engine.add_id("secondary", "widget-1", 3)
    assert engine.user_id("primary") is None and engine.user_id("secondary") is None


@pytest.mark.parametrize("role", ["Admin", "superadmin", "Super-Admin", "ADMINISTRATOR", "root"])
def test_should_know_an_administrator_however_the_role_is_spelled(role):
    assert identity_from_auth_config("secondary", {"bearer_token": "t", "role": role}).role == "admin"
    assert identity_from_auth_config("secondary", {"bearer_token": "t", "role": "editor"}).role == "user"


def test_should_not_test_a_declared_administrator_as_an_attacker():
    result = run(Board(), CRUD, admin_auth=ADMIN)
    assert cell(result, "GET /api/posts/{id}", "admin") is None


@pytest.mark.asyncio
async def test_should_call_a_public_graphql_page_information_only(monkeypatch):
    from engines.specialized import multi_role_probe
    from engines.specialized.multi_role_probe import MultiRoleProber

    monkeypatch.setattr(multi_role_probe, "validate_target_url", lambda url, **_: url)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphiql":
            return httpx.Response(200, html="<html><title>GraphiQL</title></html>")
        return httpx.Response(404, json={"error": "no"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        [found] = await MultiRoleProber(allow_private=True).probe(
            "http://app.test", paths=["/graphiql"], primary_auth={"bearer_token": "tA"}, http_client=client
        )
    assert (found["title"], found["severity"], found["runtime_verified"]) == (
        "GraphQL page reachable without login",
        "info",
        False,
    )
