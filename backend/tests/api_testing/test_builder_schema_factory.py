"""The factory the checks use: valid requests, objects only this scan may touch, honest refusals."""

from __future__ import annotations

import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import (
    NotRun,
    NotRunReason,
    Override,
    PreparedRequest,
    Source,
    ValueSource,
)
from engines.api_testing.builder.openapi import parse_spec
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Accepted, Sender, send_prepared
from engines.api_testing.context import natural_keys
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.recipes import AuthMaterial
from tests.api_testing.fake_strict_app import BASE, StrictApp

PROJECTS, PROJECT, TASKS = "/api/projects", "/api/projects/{project_id}", "/api/projects/{project_id}/tasks"
TASK = TASKS + "/{task_id}"


async def unread(_change, _response):
    raise AssertionError("nothing was to be sent")


def session(client, name="a", token="tA"):
    material = AuthMaterial(headers={"Authorization": f"Bearer {token}"})
    return IdentitySession(Identity(name=name, static_material=material), client)


def allow(*routes, **flags):
    flags = flags or {"allow_side_effect": True}
    return {(m, t): Override(method=m, template=t, **flags) for m, t in routes}


def factory_for(app, overrides=None, environment="staging", context=None):
    shapes = parse_spec(app.app.openapi())
    routes = [(s.method, s.template) for s in shapes]
    catalog = Catalog(BASE, shapes, routes=routes, overrides=overrides or {})
    sender = Sender(BASE, natural_keys=natural_keys(t for _, t in routes))
    return SchemaFactory(catalog, sender, environment=environment, context=context)


# The project body has a "contact" and a "notify" field: the side-effect rule needs the user's word.
ALLOWED = allow(("POST", "/api/projects"), ("PUT", "/api/projects/{id}"))


def owner_reads(client, who, url, change):
    async def confirm(_change, _response):
        response, _ = await send_prepared(
            who, PreparedRequest(method="GET", url=url, shape_source=Source.GENERIC), "read_back"
        )
        return _change.shows(response.json()["data"], response.text)

    return confirm


@pytest.mark.asyncio
async def test_should_create_an_object_and_know_its_natural_key():
    app = StrictApp()
    async with app.client() as client:
        result = await factory_for(app).establish_create(f"{BASE}/api/books", session(client))
    assert isinstance(result, Accepted) and result.created_id == result.request.json_body["book_title"]


@pytest.mark.asyncio
async def test_should_create_the_parent_a_nested_route_needs_and_remove_it_afterwards():
    app = StrictApp()
    factory = factory_for(app, ALLOWED)
    async with app.client() as client:
        who = session(client)
        first = await factory.establish_create(f"{BASE}{TASKS}", who)
        second = await factory.establish_create(f"{BASE}{TASKS}", who)
        assert isinstance(first, Accepted) and isinstance(second, Accepted), (first, second)
        assert len(app.rows["projects"]) == 1  # one parent per identity, not one per request
        left = await factory.cleanup()
    assert left == [] and app.rows["projects"] == {}


@pytest.mark.asyncio
async def test_should_say_the_parent_is_missing_when_it_may_not_be_built():
    app = StrictApp()
    async with app.client() as client:
        result = await factory_for(app).establish_create(f"{BASE}{TASKS}", session(client))
    assert isinstance(result, NotRun) and result.reason is NotRunReason.UNRESOLVED_DEPENDENCY
    assert result.fields == ["project_id"] and app.rows["tasks"] == {}


def _context(app, rows):
    from engines.api_testing.context import ContextEngine

    context = ContextEngine()
    for rid, owner, basis in rows:
        app.rows["projects"][rid] = {"id": rid, "ownerId": {"a": "1", "b": "2"}[owner]}
        context._claim("/api/projects", rid, owner, basis, 0.8)
    return context


@pytest.mark.asyncio
async def test_should_use_an_object_the_identity_owns_before_creating_one():
    app = StrictApp()
    context = _context(app, [("70", "a", "owner_field")])
    factory = factory_for(app, context=context)
    async with app.client() as client:
        result = await factory.establish_create(f"{BASE}{TASKS}", session(client))
        await factory.cleanup()
    assert isinstance(result, Accepted) and "/projects/70/tasks" in result.request.url
    assert "70" in app.rows["projects"]  # it was not ours to delete


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [[("70", "b", "created_by")], [("70", "a", "listed_by")]])
async def test_should_never_fill_a_parent_with_another_identitys_or_a_shared_object(rows):
    app = StrictApp()
    factory = factory_for(app, context=_context(app, rows))
    async with app.client() as client:
        result = await factory.establish_create(f"{BASE}{TASKS}", session(client))
    assert isinstance(result, NotRun) and app.rows["tasks"] == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("environment", ["production", None, "qa"])
async def test_should_build_nothing_for_production_or_an_unlabelled_target(environment):
    app = StrictApp()
    factory = factory_for(app, ALLOWED, environment=environment)
    async with app.client() as client:
        who = session(client)
        results = [
            await factory.create(f"{BASE}/api/books", who),
            await factory.establish_create(f"{BASE}{TASKS}", who),
            await factory.establish_update("PUT", f"{BASE}/api/projects/1", who, {}, unread),
            await factory.delete(f"{BASE}/api/projects/1", who),
            factory.change_for("PUT", f"{BASE}/api/projects/1", {}),
        ]
    assert all(r.reason is NotRunReason.PRODUCTION_TARGET for r in results)
    assert not any(app.rows.values())


@pytest.mark.asyncio
async def test_should_only_send_the_generic_body_to_a_route_that_does_something():
    app = StrictApp()
    factory = factory_for(app)
    async with app.client() as client:
        who = session(client)
        built = await factory.create(f"{BASE}/api/contacts", who)
        sent = await factory.establish_create(f"{BASE}/api/contacts", who)
    assert built.shape_source is Source.GENERIC
    assert sent.reason is NotRunReason.SIDE_EFFECT_NAME and sent.attempts == 1


@pytest.mark.asyncio
async def test_should_send_nothing_to_an_excluded_route():
    app = StrictApp()
    factory = factory_for(app, allow(("POST", "/api/books"), excluded=True))
    async with app.client() as client:
        result = await factory.establish_create(f"{BASE}/api/books", session(client))
    assert result.reason is NotRunReason.EXCLUDED_BY_USER and app.rows["books"] == {}
    assert factory.records[0].reason is NotRunReason.EXCLUDED_BY_USER


@pytest.mark.asyncio
async def test_should_keep_todays_request_for_a_route_nothing_describes():
    app = StrictApp()
    async with app.client() as client:
        built = await factory_for(app).create(f"{BASE}/api/unknown", session(client), {"UserId": "2"})
    assert built.shape_source is Source.GENERIC and built.json_body["comment"] == "fortknoxx-probe"
    assert built.json_body["UserId"] == "2"


@pytest.mark.asyncio
async def test_should_add_the_checks_fields_on_top_of_a_valid_body():
    app = StrictApp()
    async with app.client() as client:
        built = await factory_for(app).create(f"{BASE}/api/books", session(client), {"ownerId": "2"})
    assert built.json_body["ownerId"] == "2" and built.value_sources["ownerId"] is ValueSource.CHECK
    assert built.json_body["book_title"] and built.shape_source is Source.SPEC


async def _task(client, factory):
    who = session(client)
    created = await factory.establish_create(f"{BASE}{TASKS}", who)
    row = created.response.json()["data"]
    return who, row, f"{BASE}/api/projects/{row['project_id']}/tasks/{row['id']}"


@pytest.mark.asyncio
@pytest.mark.parametrize(("flaws", "status"), [((), 403), (("bola_patch",), 200)])
async def test_should_patch_one_field_and_replay_the_same_request_as_the_attacker(flaws, status):
    app = StrictApp(*flaws)
    factory = factory_for(app, ALLOWED)
    async with app.client() as client:
        who, row, url = await _task(client, factory)
        done = await factory.establish_update("PATCH", url, who, row, owner_reads(client, who, url, None))
        assert isinstance(done, Accepted), done
        assert list(done.request.json_body) == list(done.change.values)
        attacker = session(client, "b", "tB")
        change = factory.change_for("PATCH", url, row)
        replay = await factory.update("PATCH", url, attacker, row, change)
        response, _ = await send_prepared(attacker, replay, "attack")
    assert replay.url == done.request.url and replay.json_body == change.values
    assert response.status_code == status


@pytest.mark.asyncio
async def test_should_put_the_whole_object_with_the_change_applied():
    app = StrictApp()
    factory = factory_for(app, ALLOWED)
    async with app.client() as client:
        who = session(client)
        created = await factory.establish_create(f"{BASE}/api/projects", who)
        row = created.response.json()["data"]
        url = f"{BASE}/api/projects/{row['id']}"
        done = await factory.establish_update("PUT", url, who, row, owner_reads(client, who, url, None))
        again = await factory.update("PUT", url, who, row, done.change)
    assert isinstance(done, Accepted), done
    assert done.request.json_body["contact"] == row["contact"] and again.json_body == done.request.json_body


@pytest.mark.asyncio
async def test_should_say_an_update_did_not_persist_after_trying_other_fields():
    app = StrictApp()
    factory = factory_for(app, ALLOWED)

    async def never(change, response):
        return False

    async with app.client() as client:
        who, row, url = await _task(client, factory)
        result = await factory.establish_update("PATCH", url, who, row, never)
    assert isinstance(result, NotRun) and result.reason is NotRunReason.NOT_PERSISTED


@pytest.mark.asyncio
async def test_should_fill_the_query_parameter_a_delete_demands():
    app = StrictApp()
    factory = factory_for(app, ALLOWED)
    async with app.client() as client:
        who = session(client)
        row = (await factory.establish_create(f"{BASE}/api/projects", who)).response.json()["data"]
        request = await factory.delete(f"{BASE}/api/projects/{row['id']}", who)
        response, _ = await send_prepared(who, request)
    assert "reason=" in request.url and response.status_code == 204


@pytest.mark.asyncio
async def test_should_use_the_users_example_but_never_their_path_id_over_the_checks():
    app = StrictApp()
    override = Override(method="PUT", template="/api/projects/{id}", allow_side_effect=True,
                        body={"name": "from-user"}, params={"project_id": "999"})  # fmt: skip
    factory = factory_for(app, {("PUT", "/api/projects/{id}"): override})
    async with app.client() as client:
        change = factory.change_for("PUT", f"{BASE}/api/projects/5", {"seats": 1})
        built = await factory.update("PUT", f"{BASE}/api/projects/5", session(client), None, change)
    assert built.url == f"{BASE}/api/projects/5"
    assert built.json_body["name"] in ("from-user", *change.values.values())


@pytest.mark.asyncio
async def test_should_report_a_create_that_may_have_left_something_behind():
    app = StrictApp()
    factory = factory_for(app)
    async with app.client() as client:
        who = session(client)
        await factory.establish_create(f"{BASE}/api/books", who)  # known by its title
        assert factory.possibly_left == []
        app.app.router.routes = [r for r in app.app.router.routes if getattr(r, "path", "") != "/api/files"]

        @app.app.post("/api/files", status_code=201)
        def upload() -> dict[str, str]:
            return {"message": "stored"}

        await factory.establish_create(f"{BASE}/api/files", who)
    assert factory.possibly_left == [f"{BASE}/api/files"]
