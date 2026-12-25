"""What the scan creates it finds again and deletes, whatever goes wrong; what it cannot, it lists."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from tests.api_testing.crud_app import BASE, COLLECTION, A, B, CrudApp, routes
from tests.api_testing.write_path_support import agent_session, client_for, confirmed, run_suite


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["id", "_id", "uuid", "oid", "nested", "location", "listing"])
async def test_should_test_and_delete_whatever_the_create_answers_with(answer):
    app = CrudApp("bola_put", "bola_delete", answer=answer)
    result = await run_suite(app, routes("PUT"))
    assert confirmed(result, "FK-BL005") and confirmed(result, "FK-BL006")
    assert app.made and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []


@pytest.mark.asyncio
async def test_should_stop_creating_and_say_so_when_a_new_object_cannot_be_identified():
    app = CrudApp(answer="hidden")
    result = await run_suite(app, routes("PUT"))
    assert len(app.sent("POST", COLLECTION)) == 1
    reasons = {e["test_id"]: e["reason"] for e in result["summary"]["not_run"]}
    for test_id in ("FK-BL005", "FK-BL006", "FK-MA002", "FK-BL013"):
        assert "could not be identified" in reasons[test_id]
    [left] = result["summary"]["test_data_left_at"]
    assert (left["method"], left["url"], left["object_id"]) == ("POST", BASE + COLLECTION, None)


@pytest.mark.asyncio
async def test_should_list_what_the_application_would_not_delete():
    app = CrudApp("keeps")
    result = await run_suite(app, routes("PUT"))
    left = result["summary"]["test_data_left_at"]
    assert {entry["object_id"] for entry in left} == set(app.notes)
    assert all(
        e["method"] == "DELETE" and e["url"].endswith("/" + e["object_id"]) and e["reason"] for e in left
    )
    assert result["summary"]["status"] == "partial" and result["summary"]["warnings"]


def _nth(method: str, path: str, n: int = 1):
    seen = [0]

    def stall(request: httpx.Request) -> bool:
        if request.method == method and request.url.path == path:
            seen[0] += 1
            return seen[0] == n
        return False

    return stall


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stall",
    [
        _nth("GET", COLLECTION),  # discovery
        _nth("PUT", f"{COLLECTION}/n4"),  # an attack
        _nth("DELETE", f"{COLLECTION}/n1"),  # a clean-up
    ],
    ids=["discovery", "attack", "cleanup"],
)
async def test_should_carry_on_and_clean_up_after_a_request_that_stalls(stall):
    app = CrudApp("bola_put", answer="id", stall=stall)
    result = await run_suite(app, routes("PUT"))
    assert result["summary"]["tests_run"] > 3 and app.made and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("position", [1, 3], ids=["seed", "create"])
async def test_should_record_and_not_delete_what_an_unanswered_create_made(position):
    """No success answer, so nothing proves the object is this create's: it stays, with its address."""
    app = CrudApp("bola_put", stall=_nth("POST", COLLECTION, position))
    result = await run_suite(app, routes("PUT"))
    [left] = result["summary"]["test_data_left_at"]
    assert result["summary"]["tests_run"] > 3 and list(app.notes) == [left["object_id"]]
    assert left["url"] == f"{BASE}{COLLECTION}/{left['object_id']}" and "not deleted" in left["reason"]
    assert not app.sent("DELETE", f"{COLLECTION}/{left['object_id']}")


@pytest.mark.asyncio
async def test_should_record_the_test_a_stalled_request_hit_as_errored_and_not_as_safe():
    app = CrudApp(stall=lambda r: r.method == "PUT")
    result = await run_suite(app, routes("PUT"))
    errored = {e["test_id"]: e["reason"] for e in result["summary"]["tests_errored"]}
    assert "not answered" in errored["FK-BL005"]
    assert not any(
        o["endpoint"].startswith("PUT ") and o["outcome"] == "not_vulnerable" for o in result["observations"]
    )
    assert result["summary"]["status"] == "partial"


@pytest.mark.asyncio
async def test_should_delete_what_it_created_after_the_scan_is_stopped():
    from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
    from engines.api_testing.http import policy_of

    app = CrudApp()
    async with client_for(app) as client:
        app.stall = lambda r: (r.method == "PUT" and policy_of(client).stop()) or False
        config = AccessRunConfig(base_url=BASE, routes=routes("PUT"), primary_auth=A, secondary_auth=B)
        result = await run_access_tests(config, client)
    assert app.made and app.notes == {}
    assert any("stopped" in w for w in result["summary"]["warnings"])


@pytest.mark.asyncio
async def test_should_delete_what_it_created_when_the_task_is_cancelled():
    from engines.api_testing.access_runner import AccessRunConfig, run_access_tests

    app = CrudApp()

    def cancel(request: httpx.Request) -> bool:
        if request.method == "PUT":
            asyncio.current_task().cancel()
        return False

    app.stall = cancel
    async with client_for(app) as client:
        config = AccessRunConfig(base_url=BASE, routes=routes("PUT"), primary_auth=A, secondary_auth=B)
        task = asyncio.create_task(run_access_tests(config, client))
        with pytest.raises(asyncio.CancelledError):
            await task
    assert app.made and app.notes == {}


@pytest.mark.asyncio
async def test_should_never_put_a_hostile_id_into_a_path():
    app = CrudApp(first_id="../admin/purge?all=1")
    result = await run_suite(app, routes("PUT"))
    assert not [r for r in app.requests if "purge" in str(r.url) or "admin" in str(r.url)]
    [left] = result["summary"]["test_data_left_at"]
    assert left["object_id"] == "../admin/purge?all=1" and "cannot be used in a path" in left["reason"]


@pytest.mark.parametrize("hostile", ["../x", "a/b", "a?b=1", "a#f", "..", "a%2Fb", "a\\b", "a\nb"])
def test_should_not_learn_an_id_that_cannot_go_in_a_path(hostile):
    import json

    from engines.api_testing.context import ContextEngine

    engine = ContextEngine()
    engine.observe("primary", "GET", "/api/Notes", "/api/Notes", 200, json.dumps([{"id": hostile}]))
    engine.add_id("primary", hostile, 0)
    assert engine.resources == {} and engine.user_id("primary") is None


@pytest.mark.asyncio
async def test_should_never_request_an_object_the_agent_run_excludes():
    from engines.agent_pentest.scope import Scope
    from engines.api_testing.discovery_pass import explore

    app = CrudApp()
    for name in ("acme", "other"):
        app.notes[name] = {"id": name, "ownerId": "u1"}
    scope = Scope(exclude=(f"{COLLECTION}/acme",))
    async with client_for(app) as client:
        s = agent_session(client, routes("PUT"), scope=scope)
        await explore(s.engine, s.sessions, BASE, s.in_scope_routes())
    asked = {r.url.path for r in app.requests}
    assert f"{COLLECTION}/other" in asked and f"{COLLECTION}/acme" not in asked
    assert s.engine.unanswered == []


@pytest.mark.asyncio
async def test_should_say_how_much_a_cap_left_out(monkeypatch):
    from engines.api_testing import access_runner

    monkeypatch.setattr(access_runner, "MAX_TESTS", 3)
    result = await run_suite(CrudApp(), routes("PUT"))
    cut = [e for e in result["summary"]["left_out"] if e["what"] == "access tests"]
    assert result["summary"]["tests_run"] == 3 and cut[0]["count"] > 0
    assert result["summary"]["status"] == "partial"


@pytest.mark.asyncio
async def test_should_not_create_an_administrator_when_a_harmless_role_proves_the_point():
    app = CrudApp("role")
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert confirmed(result, "FK-MA002")
    assert not [n for n in app.made if n["role"] == "admin" or n["isAdmin"]]
    assert app.notes == {}


@pytest.mark.asyncio
async def test_should_delete_an_administrator_it_had_to_create_at_once():
    app = CrudApp("is_admin")
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert confirmed(result, "FK-MA002") and app.notes == {}
    order = [(r.method, r.content) for r in app.requests if r.method in ("POST", "DELETE")]
    for i, (method, body) in enumerate(order):
        if method == "POST" and b'"isAdmin"' in body:
            assert order[i + 1][0] == "DELETE"


@pytest.mark.asyncio
async def test_should_not_create_an_administrator_on_an_application_that_keeps_everything():
    app = CrudApp("is_admin", "keeps")
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert not [n for n in app.made if n["isAdmin"]]
    assert any(e["test_id"] == "FK-MA002" for e in result["summary"]["inconclusive"])


class _AssignsToNamedOwner(CrudApp):
    """Gives a record to the user named in ``UserId``; anyone else is told it does not exist."""

    def _create(self, user, body):
        return super()._create({"u1": "u1", "u2": "u2"}.get(body.get("UserId"), user), body)

    def _item(self, request, user, rid):
        note = self.notes.get(rid)
        if note and note["ownerId"] != user and request.method == "DELETE":
            return httpx.Response(404)
        return super()._item(request, user, rid)


@pytest.mark.asyncio
async def test_should_delete_a_forged_record_as_the_user_it_was_given_to():
    app = _AssignsToNamedOwner()
    result = await run_suite(app, routes("PUT"))
    assert app.notes == {} and result["summary"]["test_data_left_at"] == []


class _PretendsToDelete(CrudApp):
    def _item(self, request, user, rid):
        if request.method == "DELETE":
            return httpx.Response(204)
        return super()._item(request, user, rid)


@pytest.mark.asyncio
async def test_should_list_an_object_still_there_after_a_confirmed_delete():
    app = _PretendsToDelete()
    result = await run_suite(app, routes("PUT"))
    left = result["summary"]["test_data_left_at"]
    assert {e["object_id"] for e in left} == set(app.notes)
    assert all("still listed" in e["reason"] for e in left)


@pytest.mark.asyncio
async def test_should_leave_an_agent_run_with_nothing_behind():
    from services.pentest_run import _remove_created

    app = CrudApp(stall=_nth("DELETE", f"{COLLECTION}/n1"))
    async with client_for(app) as client:
        s = agent_session(client, routes("PUT"))
        from engines.api_testing.created import created_by

        await created_by(client).create(
            "setup", s.sessions["primary"], BASE + COLLECTION, {"name": "x"}, tag="x"
        )
        await _remove_created(client, s)
    assert app.notes == {} and s.data_may_be_left_at == []
