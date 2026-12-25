"""Clean-up never deletes a record it cannot show the scan made, and owns up to what it cannot verify."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.object_ids import tagged_row_id
from tests.api_testing.crud_app import COLLECTION, CrudApp, routes
from tests.api_testing.write_path_support import run_suite


class Folder(CrudApp):
    """A create adds an id-less child to a folder that was there before the scan.

    The listing is paginated and ordered by last update, so ``real3`` is off the first page until
    a create touches it. ``stall_at``: the listing request that gets no answer.
    """

    def __init__(self, *, listing: bool = True, stall_at: int = 0, answer: str = "ok") -> None:
        super().__init__()
        self.listing, self.stall_at, self.reply, self.gets = listing, stall_at, answer, 0
        self.folders = {f"real{i}": {"id": f"real{i}", "notes": []} for i in (1, 2, 3)}
        self.order, self.deleted = ["real1", "real2", "real3"], []

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == COLLECTION and method == "POST":
            body = json.loads(request.content)
            self.folders["real3"]["notes"].append({k: body.get(k) for k in ("text", "name", "comment")})
            self.order.sort(key=lambda i: i != "real3")
            reply = self.folders["real3"] if self.reply == "parent" else {"message": "ok"}
            return httpx.Response(201, json=reply)
        if path == COLLECTION:
            self.gets += 1
            if self.gets == self.stall_at:
                raise httpx.ReadTimeout("stalled", request=request)
            if not self.listing:
                return httpx.Response(405)
            return httpx.Response(200, json=[self.folders[i] for i in self.order[:2] if i in self.folders])
        rid = path.rsplit("/", 1)[1]
        if rid not in self.folders:
            return httpx.Response(404, json={"error": "not found"})
        if method == "DELETE":
            self.deleted.append(rid)
            del self.folders[rid]
            return httpx.Response(204)
        return httpx.Response(200, json=self.folders[rid])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [Folder(), Folder(listing=False, answer="parent"), *(Folder(stall_at=n) for n in range(1, 6))],
    ids=["parent-moves-to-page-1", "create-answers-parent", *(f"stall-{n}" for n in range(1, 6))],
)
async def test_should_never_delete_the_folder_its_child_went_into(app):
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == []
    assert result["summary"]["test_data_left_at"]


class Upsert(CrudApp):
    """A create is answered with an existing record's id and echoes the body; nothing changes."""

    def __init__(self, *, item_get: bool = True, listing_stalls: bool = False) -> None:
        super().__init__()
        self.item_get, self.listing_stalls = item_get, listing_stalls
        self.notes = {f"real{i}": {"id": f"real{i}", "ownerId": "u1", "text": "REAL"} for i in range(30)}

    def _create(self, user: str, body: dict) -> httpx.Response:
        return httpx.Response(200, json={"id": "real25", **body})

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == COLLECTION and request.method == "GET":
            if self.listing_stalls:
                raise httpx.ReadTimeout("stalled", request=request)
            return httpx.Response(200, json=list(self.notes.values())[:10])
        return super()._handle(request)


@pytest.mark.asyncio
@pytest.mark.parametrize("stalls", [False, True], ids=["off-the-first-page", "listing-never-answers"])
async def test_should_never_adopt_an_echoed_id_whose_record_is_not_what_was_sent(stalls):
    app = Upsert(listing_stalls=stalls)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert "real25" in app.notes and not app.sent("DELETE", f"{COLLECTION}/real25")
    assert result["summary"]["test_data_left_at"]


def test_should_not_climb_from_an_id_less_child_to_its_parent():
    assert tagged_row_id([{"id": "f1", "notes": [{"text": "tag-1"}]}], "/api/Notes", "tag-1") is None
    assert tagged_row_id([{"id": "f1", "latest": {"text": "tag-1"}}], "/api/Notes", "tag-1") is None


@pytest.mark.parametrize("wrapper", ["body", "attributes", "content"])
def test_should_still_read_an_id_beside_the_objects_own_attributes(wrapper):
    assert tagged_row_id([{"id": "n3", wrapper: {"text": "tag-2"}}], "/api/Notes", "tag-2") == "n3"


class LyingDelete(CrudApp):
    """DELETE says yes and does nothing, no item GET, and the listing only ever shows the first record."""

    def __init__(self) -> None:
        super().__init__("is_admin")

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == COLLECTION and method == "GET":
            return httpx.Response(200, json=list(self.notes.values())[:1])
        if path.startswith(COLLECTION + "/") and method in ("GET", "DELETE"):
            return httpx.Response(204 if method == "DELETE" else 405)
        return super()._handle(request)


@pytest.mark.asyncio
async def test_should_not_take_a_listing_that_never_showed_an_object_as_proof_it_is_gone():
    app = LyingDelete()
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    # The second object is never listed, so nothing shows it is new: it is neither deleted nor followed by more.
    left = {e["object_id"] for e in result["summary"]["test_data_left_at"]}
    assert app.notes and left == set(app.notes)
    assert not [n for n in app.notes.values() if n["isAdmin"]]
