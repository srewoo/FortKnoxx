"""What is created, what is called removed, and which address a request may reach."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.classify import created_id
from engines.api_testing.builder.model import NotRun, NotRunReason, Override, PreparedRequest, Source
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Accepted, Sender
from engines.api_testing.context import ContextEngine
from tests.api_testing.builder_kit import BASE, client, fields, session, shape

TEXT = {"type": "string"}
TEAMS = shape("POST", "/api/teams", {"title": TEXT}, ["title"])
MEMBERS = shape("POST", "/api/members", {"teamId": TEXT}, ["teamId"])
DROP = ("DELETE", "/api/teams/{id}")


class Teams:
    """Creates teams and members; ``on_delete`` and ``on_get`` decide what the item routes answer."""

    def __init__(self, on_delete=None, on_get=None):
        self.requests: list[tuple[str, str]] = []
        self.gone = False
        self.on_delete = on_delete or (lambda app: self._remove())
        self.on_get = on_get or (lambda app: httpx.Response(404 if app.gone else 200, json={"id": 1}))

    def _remove(self):
        self.gone = True
        return httpx.Response(204)

    def __call__(self, request):
        self.requests.append((request.method, request.url.raw_path.decode()))
        if request.method == "GET":
            return self.on_get(self)
        if request.method == "DELETE":
            return self.on_delete(self)
        return httpx.Response(201, json={"id": len(self.requests)})


def factory_for(shapes, routes=(), overrides=None, context=None):
    known = [(s.method, s.template) for s in shapes] + list(routes)
    catalog = Catalog(BASE, shapes, routes=known, overrides=overrides or {})
    return SchemaFactory(catalog, Sender(BASE), environment="staging", context=context)


async def run_cleanup(app):
    factory = factory_for([TEAMS, MEMBERS], [DROP])
    async with client(app) as http:
        result = await factory.establish_create(f"{BASE}/api/members", session(http))
        assert isinstance(result, Accepted), result
        return await factory.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, json={"error": "not allowed"}),
        httpx.Response(200, json={"success": False}),
        httpx.Response(404, json={"error": "no route"}),
        httpx.Response(410),
    ],
)
async def test_should_list_an_object_whose_delete_did_not_remove_it(answer):
    left = await run_cleanup(Teams(on_delete=lambda app: answer))
    assert left == [f"{BASE}/api/teams/1"]


@pytest.mark.asyncio
async def test_should_list_an_object_at_an_address_that_never_answered():
    missing = httpx.Response(404, json={"error": "no"})
    left = await run_cleanup(Teams(on_delete=lambda app: missing, on_get=lambda app: missing))
    assert len(left) == 1


@pytest.mark.asyncio
async def test_should_accept_a_404_only_for_an_object_seen_before_and_gone_after():
    def vanish(app):
        app.gone = True
        return httpx.Response(404)

    assert await run_cleanup(Teams(on_delete=vanish)) == []
    assert await run_cleanup(Teams()) == []


def answer(doc, **headers):
    return httpx.Response(201, json=doc, headers=headers)


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ({"id": 500, "data": {"id": 1}}, "500"),
        ({"id": 9, "result": {"id": 2}}, "9"),
        ({"author": {"id": 3}}, None),
        ({"project": {"id": 4}}, "4"),
        ({"data": {"id": 5}}, "5"),
        ({"status": "ok", "result": {"id": 6}}, "6"),
    ],
)
def test_should_take_the_new_objects_own_id(doc, expected):
    assert created_id(answer(doc), f"{BASE}/api/projects") == expected


def test_should_trust_neither_when_the_body_and_the_location_disagree():
    resp = answer({"id": 1}, location="/api/projects/2")
    assert created_id(resp, f"{BASE}/api/projects") is None
    assert created_id(answer({"id": 2}, location="/api/projects/2"), f"{BASE}/api/projects") == "2"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("location", "listed"),
    [
        ("/api/teams/7", "/api/teams/7"),
        ("/login", "/api/teams"),
        ("http://evil.test/api/teams/7", "/api/teams"),
    ],
)
async def test_should_report_a_redirected_create_as_possibly_left_and_send_nothing_more(location, listed):
    posts = []

    def app(request):
        posts.append(fields(request))
        return httpx.Response(303, headers={"Location": location})

    factory = factory_for([TEAMS], [DROP])
    async with client(app) as http:
        result = await factory.establish_create(f"{BASE}/api/teams", session(http))
        left = await factory.cleanup()
    assert isinstance(result, NotRun) and result.reason is NotRunReason.REDIRECTED
    assert len(posts) == 1 and factory.possibly_left == [f"{BASE}{listed}"] and left == []


@pytest.mark.asyncio
async def test_should_obey_an_exclusion_for_a_route_only_the_override_names():
    excluded = Override(method="DELETE", template="/api/users/{name}", excluded=True)
    factory = factory_for([], overrides={("DELETE", "/api/users/{id}"): excluded})
    async with client(Teams()) as http:
        result = await factory.delete(f"{BASE}/api/users/alice", session(http))
    assert isinstance(result, NotRun) and result.reason is NotRunReason.EXCLUDED_BY_USER


@pytest.mark.asyncio
async def test_should_not_create_a_parent_whose_delete_route_the_user_excluded():
    excluded = Override(method="DELETE", template="/api/teams/{id}", excluded=True)
    factory = factory_for([TEAMS, MEMBERS], [DROP], overrides={DROP: excluded})
    app = Teams()
    async with client(app) as http:
        result = await factory.establish_create(f"{BASE}/api/members", session(http))
    # The generic body still goes to the route itself, as before; the parent is never created.
    assert isinstance(result, Accepted) and result.request.shape_source is Source.GENERIC
    assert ("POST", "/api/teams") not in app.requests


NESTED = shape("POST", "/api/orgs/{orgId}/things", {"title": TEXT}, ["title"])


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["..", ".", ""])
async def test_should_send_nothing_when_an_id_would_change_the_address(bad):
    override = Override(method="POST", template="/api/orgs/{orgId}/things", params={"orgId": bad})
    app = Teams()
    factory = factory_for([NESTED], overrides={("POST", "/api/orgs/{id}/things"): override})
    async with client(app) as http:
        who = session(http)
        results = [
            await factory.establish_create(f"{BASE}/api/orgs/{{orgId}}/things", who),
            await factory.create(f"{BASE}/api/orgs/{{orgId}}/things", who),
        ]
    assert all(r.reason is NotRunReason.UNSATISFIABLE_CONSTRAINT for r in results), results
    assert app.requests == []


@pytest.mark.asyncio
async def test_should_send_nothing_for_a_dot_segment_id_seen_on_the_target():
    context = ContextEngine()
    context._claim("/api/orgs", "..", "a", "created_by", 0.9)
    app = Teams()
    factory = factory_for([NESTED], [("POST", "/api/orgs")], context=context)
    async with client(app) as http:
        result = await factory.establish_create(f"{BASE}/api/orgs/{{orgId}}/things", session(http))
    assert isinstance(result, NotRun) and app.requests == []


@pytest.mark.asyncio
async def test_should_fill_a_placeholder_from_the_users_value():
    override = Override(method="POST", template="/api/orgs/{orgId}/things", params={"orgId": "a b"})
    app = Teams()
    factory = factory_for([NESTED], overrides={("POST", "/api/orgs/{id}/things"): override})
    async with client(app) as http:
        built = await factory.create(f"{BASE}/api/orgs/{{orgId}}/things", session(http))
    assert isinstance(built, PreparedRequest) and built.url == f"{BASE}/api/orgs/a%20b/things"


@pytest.mark.asyncio
async def test_should_not_pick_the_record_a_post_on_an_item_writes_to():
    context = ContextEngine()
    context._claim("/api/orgs", "1", "a", "owner_field", 0.8)
    item = shape("POST", "/api/orgs/{orgId}", {"title": TEXT})
    app = Teams()
    factory = factory_for([item], [("POST", "/api/orgs")], context=context)
    async with client(app) as http:
        result = await factory.establish_create(f"{BASE}/api/orgs/{{orgId}}", session(http))
    assert isinstance(result, NotRun) and result.reason is NotRunReason.UNRESOLVED_DEPENDENCY
    assert app.requests == []
