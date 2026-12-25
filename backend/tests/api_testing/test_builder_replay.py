"""The attack replays exactly what the owner had accepted and saw persist."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import Change, NotRun, NotRunReason, PreparedRequest, Source
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Accepted, Sender, send_prepared
from tests.api_testing.builder_kit import BASE, client, fields, session, shape

ITEM = f"{BASE}/api/notes/1"
TEXT = {"type": "string"}


class Notes:
    """No ownership check at all. Keeps only ``keeps``; with ``form_only`` JSON is refused,
    and a body without the fields in ``requires`` is turned away."""

    def __init__(self, keeps=("beta",), form_only=False, requires=()):
        self.row, self.keeps, self.form_only, self.requires = {}, keeps, form_only, requires
        self.sent: list[tuple[str, dict]] = []

    def __call__(self, request):
        if request.method == "GET":
            return httpx.Response(200, json=self.row)
        kind = request.headers.get("content-type", "")
        if self.form_only and "urlencoded" not in kind:
            return httpx.Response(415, json={"error": "unsupported"})
        body = fields(request)
        if not set(self.requires) <= set(body):
            return httpx.Response(400, json={"error": "bad request"})
        self.sent.append((kind, body))
        self.row.update({k: v for k, v in body.items() if k in self.keeps})
        return httpx.Response(200, json={"ok": True})


def factory_for(*shapes):
    routes = [(s.method, s.template) for s in shapes]
    return SchemaFactory(Catalog(BASE, shapes, routes=routes), Sender(BASE), environment="staging")


def reads(http, who):
    async def persisted(change, _response):
        response, _ = await send_prepared(
            who, PreparedRequest(method="GET", url=ITEM, shape_source=Source.GENERIC), "read_back"
        )
        return change.shows(response.json(), response.text)

    return persisted


async def attack(factory, http, method, role="user"):
    attacker = session(http, "b", role)
    change = factory.change_for(method, ITEM, {})
    replay = await factory.update(method, ITEM, attacker, {}, change)
    response, _ = await send_prepared(attacker, replay, "attack")
    seen = await http.get(ITEM)
    return change, replay, change.shows(seen.json(), seen.text), response


@pytest.mark.asyncio
async def test_should_attack_with_the_field_that_persisted_not_the_first_ranked_one():
    app = Notes(keeps=("beta",))
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"alpha": TEXT, "beta": TEXT}))
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
        assert isinstance(done, Accepted), done
        change, _, visible, _ = await attack(factory, http, "PUT")
    assert list(change.values) == ["beta"] and change.marker != done.change.marker
    assert visible  # the flaw is there, so the owner must see the attacker's value


@pytest.mark.asyncio
async def test_should_replay_the_owners_content_type_for_an_attacker_with_another_role():
    form = "application/x-www-form-urlencoded"
    app = Notes(keeps=("title",), form_only=True)
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"title": TEXT}, other=(form,)))
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
        assert isinstance(done, Accepted), done
        _, replay, visible, response = await attack(factory, http, "PUT", role="admin")
    assert replay.content_type == form and response.status_code == 200 and visible


@pytest.mark.asyncio
async def test_should_try_the_generic_body_when_the_shape_has_no_field_to_change():
    app = Notes(keeps=("title",))
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"count": {"type": "integer"}}))
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, None, reads(http, who))
        assert isinstance(done, Accepted), done
        _, replay, visible, _ = await attack(factory, http, "PUT")
    assert done.request.shape_source is Source.GENERIC and replay.shape_source is Source.GENERIC
    assert visible


@pytest.mark.asyncio
async def test_should_try_the_generic_body_when_no_field_of_the_shape_persists():
    app = Notes(keeps=("title",))
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"nickname": TEXT}))
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
    assert isinstance(done, Accepted), done
    assert "title" in app.sent[-1][1] and factory.records[-1].status_kind == "built"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("properties", "reason"),
    [({"nickname": TEXT}, NotRunReason.NOT_PERSISTED), ({}, NotRunReason.NO_MUTABLE_FIELD)],
)
async def test_should_keep_the_first_reason_when_the_generic_body_fails_too(properties, reason):
    app = Notes(keeps=())
    factory = factory_for(shape("PUT", "/api/notes/{id}", properties))
    async with client(app) as http:
        who = session(http)
        result = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
    assert isinstance(result, NotRun) and result.reason is reason
    assert "title" in app.sent[-1][1] and factory.records[-1].reason is reason
    assert factory.sender.recipe("user", "PUT", "/api/notes/{id}") is None


@pytest.mark.asyncio
async def test_should_demand_a_read_back_before_calling_an_update_accepted():
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"title": TEXT}))
    async with client(Notes()) as http:
        with pytest.raises(TypeError):
            await factory.establish_update("PUT", ITEM, session(http), {})


@pytest.mark.asyncio
async def test_should_build_from_the_object_read_back_when_nothing_describes_the_route():
    app = Notes(keeps=("nickname",))
    factory = factory_for()
    row = {"id": "1", "nickname": "old", "ownerId": "7"}
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PATCH", ITEM, who, row, reads(http, who))
    assert isinstance(done, Accepted), done
    assert done.request.shape_source is Source.OBSERVED and list(done.request.json_body) == ["nickname"]


@pytest.mark.asyncio
async def test_should_not_send_an_observed_body_that_would_do_something():
    app = Notes(keeps=("email",))
    factory = factory_for()
    async with client(app) as http:
        who = session(http)
        await factory.establish_update("PUT", ITEM, who, {"email": "x@example.com"}, reads(http, who))
    assert all("email" not in body for _, body in app.sent)


@pytest.mark.asyncio
async def test_should_not_keep_data_under_a_name_the_target_itself_put_forward():
    # The first answer names "people.names", the builder adds it, and the second answer is the same.
    def echo(_request):
        return httpx.Response(200, json={"success": False, "people": {"names": ["Alice Smith"]}})

    factory = factory_for(shape("POST", "/api/things", {"title": TEXT}, ["title"]))
    async with client(echo) as http:
        result = await factory.establish_create(f"{BASE}/api/things", session(http))
    assert isinstance(result, NotRun) and "Alice" not in result.message
    assert all("Alice" not in record.message for record in factory.records)


async def established_then_attacked(app, *shapes):
    factory = factory_for(*shapes)
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
        assert isinstance(done, Accepted), done
        change, _, visible, _ = await attack(factory, http, "PUT")
    assert isinstance(change, Change) and change.marker != done.change.marker
    return done, change, visible


@pytest.mark.asyncio
async def test_should_attack_the_persisted_field_when_only_the_generic_body_was_accepted():
    app = Notes(keeps=("nickname",), requires=("title",))  # the description is out of date
    stale = shape("PUT", "/api/notes/{id}", {"nickname": TEXT}, ["nickname"])
    done, change, visible = await established_then_attacked(app, stale)
    assert done.request.shape_source is Source.GENERIC
    assert list(change.values) == ["nickname"] and visible


@pytest.mark.asyncio
async def test_should_still_attack_a_put_whose_description_declares_no_body():
    done, change, visible = await established_then_attacked(
        Notes(keeps=("title",)), shape("PUT", "/api/notes/{id}")
    )
    assert set(change.values) == set(done.change.values) and visible


@pytest.mark.asyncio
async def test_should_attack_the_persisted_field_when_a_lower_trusted_shape_was_accepted():
    app = Notes(keeps=("label",), requires=("kind",))
    spec = shape("PUT", "/api/notes/{id}", {"label": TEXT}, ["label"])
    traffic = shape("PUT", "/api/notes/{id}", {"kind": TEXT}, ["kind"], source=Source.TRAFFIC)
    done, change, visible = await established_then_attacked(app, spec, traffic)
    assert done.request.shape_source is Source.TRAFFIC
    assert list(change.values) == ["label"] and visible


@pytest.mark.asyncio
@pytest.mark.parametrize("requires", [(), ("title",)])  # the shape accepted, or only the generic body
async def test_should_use_the_field_seen_to_persist_for_another_item_of_the_route(requires):
    app = Notes(keeps=("beta",), requires=requires)
    factory = factory_for(shape("PUT", "/api/notes/{id}", {"alpha": TEXT, "beta": TEXT}))
    async with client(app) as http:
        who = session(http)
        done = await factory.establish_update("PUT", ITEM, who, {}, reads(http, who))
        assert isinstance(done, Accepted), done
        other = factory.change_for("PUT", f"{BASE}/api/notes/2", {})
    assert isinstance(other, Change) and list(other.values) == ["beta"]
