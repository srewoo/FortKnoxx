"""Clean-up deletes only what the scan made, and says when it cannot show the object is gone."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.object_ids import safe_segment, tagged_row_id
from tests.api_testing.crud_app import BASE, COLLECTION, A, B, CrudApp, routes
from tests.api_testing.write_path_support import client_for, run_suite


class Folders(CrudApp):
    """The listing answers with folders that hold the notes; the create names no id."""

    def __init__(self) -> None:
        super().__init__(answer="listing")
        self.folder_deleted = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == f"{COLLECTION}/f1" and request.method == "DELETE":
            self.folder_deleted = True
            return httpx.Response(204)
        if request.url.path == COLLECTION and request.method == "GET":
            user = {"Bearer tA": "u1", "Bearer tB": "u2"}.get(request.headers.get("Authorization", ""))
            notes = [n for n in self.notes.values() if n["ownerId"] == user]
            self.requests.append(request)
            return httpx.Response(200, json=[{"id": "f1", "name": "REAL DATA", "notes": notes}])
        return super().__call__(request)


@pytest.mark.asyncio
async def test_should_never_delete_the_parent_of_a_nested_row_it_created():
    app = Folders()
    result = await run_suite(app, routes("PUT"))
    assert app.made and not app.folder_deleted and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []


def test_should_take_the_innermost_object_that_holds_the_tag():
    doc = [{"id": "f1", "latest": {"id": "n2", "text": "tag-1"}}, {"id": "n3", "body": {"text": "tag-2"}}]
    assert tagged_row_id(doc, "/api/Notes", "tag-1") == "n2"
    assert tagged_row_id(doc, "/api/Notes", "tag-2") == "n3"


class Echoes(CrudApp):
    """Every create is answered with a record that already existed."""

    def __init__(self) -> None:
        super().__init__()
        self.notes["old"] = {"id": "old", "ownerId": "u1", "text": "REAL DATA"}

    def _create(self, user: str, body: dict) -> httpx.Response:
        return httpx.Response(200, json={"id": "old", **body})


@pytest.mark.asyncio
async def test_should_never_adopt_an_id_that_existed_before_the_first_create():
    app = Echoes()
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert "old" in app.notes and not app.sent("DELETE", f"{COLLECTION}/old")
    assert result["summary"]["test_data_left_at"]


class NoOpDelete(CrudApp):
    """DELETE is answered with success and does nothing; after an administrator's, nothing can be listed."""

    def __init__(self, *flaws: str, item_get: bool = True) -> None:
        super().__init__(*flaws, answer="id")
        self.item_get, self.blind = item_get, False  # the listing stops once an administrator is deleted

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == COLLECTION and request.method == "GET" and self.blind:
            return httpx.Response(405)
        if path.startswith(COLLECTION + "/") and request.method == "DELETE":
            self.requests.append(request)
            self.blind = self.blind or bool(self.notes.get(path.rsplit("/", 1)[1], {}).get("isAdmin"))
            return httpx.Response(204)
        if path.startswith(COLLECTION + "/") and request.method == "GET" and not self.item_get:
            return httpx.Response(405)
        return super().__call__(request)


@pytest.mark.asyncio
async def test_should_list_what_a_delete_that_did_nothing_left_behind():
    app = NoOpDelete("is_admin")
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    left = result["summary"]["test_data_left_at"]
    assert app.notes and {e["object_id"] for e in left} == set(app.notes)
    assert not [n for n in app.notes.values() if n["isAdmin"]]  # none is made once objects stick


@pytest.mark.asyncio
async def test_should_call_an_administrator_unverified_when_nothing_can_show_it_is_gone():
    app = NoOpDelete("is_admin", item_get=False)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    admins = {n["id"] for n in app.notes.values() if n["isAdmin"]}
    left = {e["object_id"]: e["reason"] for e in result["summary"]["test_data_left_at"]}
    assert admins and admins <= set(left)
    assert all("nothing can show" in left[rid] for rid in admins)


@pytest.mark.asyncio
@pytest.mark.parametrize("position", [1, 2, 3, 4])
async def test_should_search_again_when_the_identifying_listing_did_not_answer(position):
    seen = [0]

    def stall(request: httpx.Request) -> bool:
        if request.method == "GET" and request.url.path == COLLECTION:
            seen[0] += 1
            return seen[0] == position
        return False

    app = CrudApp(answer="listing", stall=stall)
    result = await run_suite(app, routes("PUT"))
    assert app.notes == {} and result["summary"]["test_data_left_at"] == []


@pytest.mark.parametrize("hostile", ["..;", ".;x", ";a", "..;/"])
def test_should_not_use_an_id_that_a_server_reads_as_a_parent_directory(hostile):
    assert not safe_segment(hostile)


@pytest.mark.asyncio
async def test_should_delete_what_it_created_when_cancelled_while_still_seeding():
    app, posts = CrudApp(), [0]

    def cancel(request: httpx.Request) -> bool:
        if request.method == "POST":
            posts[0] += 1
            if posts[0] == 2:
                raise asyncio.CancelledError  # raised here, so it cannot land later, inside a proof
        return False

    app.stall = cancel
    async with client_for(app) as client:
        config = AccessRunConfig(base_url=BASE, routes=routes("PUT"), primary_auth=A, secondary_auth=B)
        with pytest.raises(asyncio.CancelledError):
            await run_access_tests(config, client)
    assert len(app.made) == 1 and app.notes == {}


@pytest.mark.asyncio
async def test_should_try_patch_when_put_is_guarded(monkeypatch):
    from engines.specialized import write_access_probe
    from engines.specialized.write_access_probe import WriteAccessProbe

    monkeypatch.setattr(write_access_probe, "validate_target_url", lambda url, **_: url)

    app = CrudApp("bola_patch", updates=("PUT", "PATCH"))
    async with client_for(app) as client:
        found = await WriteAccessProbe(allow_private=True).probe(
            "http://app.test", collections=[COLLECTION], primary_auth=A, secondary_auth=B, http_client=client
        )
    writes = {f["method"] for f in found if f["title"].endswith("(cross-user write)")}
    assert writes == {"PATCH"}
    markers = {r.method: r.content for r in app.requests if r.method in ("PUT", "PATCH")}
    assert markers["PUT"] != markers["PATCH"]


@pytest.mark.asyncio
async def test_should_report_what_the_write_probe_left_and_could_not_cover(monkeypatch):
    from engines.specialized import write_access_probe
    from engines.specialized.write_access_probe import WriteAccessProbe

    monkeypatch.setattr(write_access_probe, "validate_target_url", lambda url, **_: url)

    app = CrudApp("keeps")
    probe = WriteAccessProbe(allow_private=True)
    async with client_for(app) as client:
        many = [COLLECTION, *(f"/api/c{i}" for i in range(25))]
        await probe.probe(
            "http://app.test", collections=many, primary_auth=A, secondary_auth=B, http_client=client
        )
    report = probe.report()
    assert report["status"] == "partial" and report["reason"] == report["warnings"][0]
    text = " ".join(report["warnings"])
    assert "6 collections" in text and "may still be on the target" in text
    assert report["test_data_left_at"] == probe.test_data_left_at != []
