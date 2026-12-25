"""Which object a field names, and what a scan may create to fill it."""

from __future__ import annotations

import json
from itertools import count

import httpx
import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import (
    BodyShape,
    NotRun,
    NotRunReason,
    OperationShape,
    Override,
    Source,
)
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Accepted, Sender
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.recipes import AuthMaterial

BASE = "http://app.test"


async def unread(_change, _response):
    raise AssertionError("nothing was to be sent")


def shape(template, *required):
    schema = {"type": "object", "properties": {n: {"type": "string"} for n in required},
              "required": list(required)}  # fmt: skip
    body = BodyShape(content_type="application/json", schema_=schema)
    return OperationShape(method="POST", template=template, source=Source.SPEC, body=body)


class Api:
    """Validates: a POST without the fields its route requires is refused."""

    def __init__(self, shapes, delete_status=204):
        self.required = {s.template: s.body.schema_["required"] for s in shapes}
        self.requests, self.made, self.ids, self.delete_status = [], [], count(1), delete_status

    def __call__(self, request):
        path, sent = request.url.path, json.loads(request.content or b"null")
        self.requests.append((request.method, path, sent))
        if request.method == "DELETE":
            return httpx.Response(self.delete_status)
        if set(self.required.get(path, [])) - set(sent or {}):
            return httpx.Response(422, json={"error": "invalid"})
        self.made.append(path)
        return httpx.Response(201, json={"id": next(self.ids)})


async def create(api, shapes, routes=(), overrides=None, collection="/api/reviews"):
    catalog = Catalog(BASE, shapes, routes=[(s.method, s.template) for s in shapes] + list(routes),
                      overrides=overrides or {})  # fmt: skip
    factory = SchemaFactory(catalog, Sender(BASE), environment="staging")
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        material = AuthMaterial(headers={"Authorization": "Bearer t"})
        who = IdentitySession(Identity(name="a", static_material=material), client)
        result = await factory.establish_create(BASE + collection, who)
        return result, await factory.cleanup()


REVIEW = [shape("/api/books", "title"), shape("/api/reviews", "bookId")]


@pytest.mark.asyncio
async def test_should_create_the_referenced_object_and_delete_it():
    api = Api(REVIEW)
    result, left = await create(api, REVIEW, routes=[("DELETE", "/api/books/{id}")])
    assert isinstance(result, Accepted) and result.request.json_body == {"bookId": "1"}
    assert left == [] and api.requests[-1][:2] == ("DELETE", "/api/books/1")


@pytest.mark.asyncio
async def test_should_list_a_parent_the_application_would_not_delete():
    _, left = await create(Api(REVIEW, delete_status=405), REVIEW, routes=[("DELETE", "/api/books/{id}")])
    assert left == [f"{BASE}/api/books/1"]


@pytest.mark.asyncio
async def test_should_not_create_a_parent_that_cannot_be_removed_unless_told_to():
    api = Api(REVIEW)
    result, left = await create(api, REVIEW)
    assert isinstance(result, NotRun) and result.reason is NotRunReason.PARENT_NOT_DELETABLE
    assert api.made == [] and [r[1] for r in api.requests if r[1] == "/api/books"] == [] and left == []
    allowed = {("POST", "/api/books"): Override(method="POST", template="/api/books", allow_unremovable=True)}
    result, left = await create(api, REVIEW, overrides=allowed)
    assert isinstance(result, Accepted) and left == [f"{BASE}/api/books/1"]


@pytest.mark.asyncio
async def test_should_give_up_on_a_cycle():
    shapes = [shape("/api/as", "beeId"), shape("/api/bees", "aId")]
    api = Api(shapes)
    routes = [("DELETE", "/api/as/{id}"), ("DELETE", "/api/bees/{id}")]
    result, _ = await create(api, shapes, routes=routes, collection="/api/as")
    assert isinstance(result, NotRun) and result.reason is NotRunReason.UNRESOLVED_DEPENDENCY
    assert api.made == [] and len(api.requests) <= 2


@pytest.mark.asyncio
async def test_should_stop_after_three_levels():
    chain = [shape("/api/as", "beeId"), shape("/api/bees", "ceeId"), shape("/api/cees", "deeId"),
             shape("/api/dees", "gnuId"), shape("/api/gnus", "name")]  # fmt: skip
    routes = [("DELETE", f"{s.template}/{{id}}") for s in chain]
    api = Api(chain)
    result, _ = await create(api, chain, routes=routes, collection="/api/as")
    assert isinstance(result, NotRun) and api.made == []
    assert result.reason is NotRunReason.UNRESOLVED_DEPENDENCY
    assert "/api/dees" in [r[1] for r in api.requests] and "/api/gnus" not in [r[1] for r in api.requests]
    made, _ = await create(Api(chain), chain, routes=routes, collection="/api/bees")
    assert isinstance(made, Accepted)  # three levels below is still within reach


@pytest.mark.asyncio
async def test_should_follow_a_value_the_scan_saw_flow_between_routes():
    from engines.api_testing.context import ContextEngine

    shapes = [shape("/api/catalogue", "title"), shape("/api/reviews", "itemRef_id")]
    api = Api(shapes)
    context = ContextEngine(edges={("/api/catalogue", "id", "/api/reviews", "itemRef_id")})
    catalog = Catalog(BASE, shapes, routes=[("DELETE", "/api/catalogue/{id}")])
    factory = SchemaFactory(catalog, Sender(BASE), environment="staging", context=context)
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        who = IdentitySession(Identity(name="a", static_material=AuthMaterial()), client)
        result = await factory.establish_create(f"{BASE}/api/reviews", who)
    assert isinstance(result, Accepted) and result.request.json_body == {"itemRef_id": "1"}


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH"])
async def test_should_never_choose_which_record_a_write_lands_on(method):
    # Not from an object the identity owns, and not from the user's override either.
    from engines.api_testing.context import ContextEngine

    item = shape("/api/books/{id}", "title").model_copy(update={"method": method})
    context = ContextEngine()
    context._claim("/api/books", "7", "a", "created_by", 0.9)
    override = Override(method=method, template="/api/books/{id}", params={"id": "7"})
    catalog = Catalog(BASE, [item], routes=[("POST", "/api/books")],
                      overrides={(method, "/api/books/{id}"): override})  # fmt: skip
    factory = SchemaFactory(catalog, Sender(BASE), environment="staging", context=context)
    api = Api([])
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        who = IdentitySession(Identity(name="a", static_material=AuthMaterial()), client)
        url = f"{BASE}/api/books/{{id}}"
        if method == "DELETE":
            result = await factory.delete(url, who)
        else:
            result = await factory.establish_update(method, url, who, {}, unread)
    assert isinstance(result, NotRun) and result.reason is NotRunReason.UNRESOLVED_DEPENDENCY
    assert api.requests == []


@pytest.mark.asyncio
async def test_should_not_let_a_deep_failure_count_against_a_shallower_request():
    chain = [shape("/api/as", "beeId"), shape("/api/bees", "ceeId"), shape("/api/cees", "deeId"),
             shape("/api/dees", "gnuId"), shape("/api/gnus", "name")]  # fmt: skip
    api = Api(chain)
    catalog = Catalog(BASE, chain, routes=[("DELETE", f"{s.template}/{{id}}") for s in chain])
    factory = SchemaFactory(catalog, Sender(BASE), environment="staging")
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        who = IdentitySession(Identity(name="a", static_material=AuthMaterial()), client)
        deep = await factory.establish_create(f"{BASE}/api/as", who)
        near = await factory.establish_create(f"{BASE}/api/bees", who)
    assert isinstance(deep, NotRun) and isinstance(near, Accepted)
