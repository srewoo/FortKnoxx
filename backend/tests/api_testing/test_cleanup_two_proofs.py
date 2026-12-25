"""A DELETE needs two proofs: the id was not there before the scan's create, and the object holds its marker."""

from __future__ import annotations

import httpx
import pytest

from tests.api_testing.crud_app import COLLECTION, CrudApp, routes
from tests.api_testing.write_path_support import run_suite

OLD = "2020-01-01T00:00:00Z"


class Seeded(CrudApp):
    """Thirty records from before the scan, ten to a listing page."""

    def __init__(self, **extra: object) -> None:
        super().__init__()
        self.notes = {
            f"real{i}": {"id": f"real{i}", "ownerId": "u1", "text": "REAL", **extra} for i in range(30)
        }
        self.real = set(self.notes)
        self.deleted: list[str] = []

    def listing(self) -> list[dict]:
        return list(self.notes.values())[:10]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == COLLECTION and method == "GET":
            return httpx.Response(200, json=self.listing())
        if path.startswith(COLLECTION + "/") and method == "DELETE":
            rid = path.rsplit("/", 1)[1]
            if rid in self.real:
                self.deleted.append(rid)
        return super()._handle(request)


class Upsert(Seeded):
    """The sent text is written into a record off the first page, with a stamp nothing can rely on."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.notes["real25"]["text"] = body.get("text")
        return httpx.Response(200, json={"id": "real25"})


class SummaryWithoutStamp(Upsert):
    """The item says it is old, the listing summary does not, and the written row moves to page one."""

    def listing(self) -> list[dict]:
        rows = sorted(self.notes.values(), key=lambda r: r["text"] == "REAL")[:10]
        return [{"id": r["id"], "text": r["text"]} for r in rows]


class Preview(Seeded):
    """A message is appended to a thread and copied into the thread's preview."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.notes["real25"]["text"] = body.get("text")
        return httpx.Response(201, json={"id": "real25"})


class Restore(Seeded):
    """201 with an archived record's id: the list starts to show it; it never holds the marker."""

    def __init__(self, shown: list[str], **extra: object) -> None:
        super().__init__(**extra)
        self.active = list(shown)

    def listing(self) -> list[dict]:
        return [self.notes[i] for i in self.active if i in self.notes]

    def _create(self, user: str, body: dict) -> httpx.Response:
        if "real25" not in self.active:
            self.active.append("real25")
        return httpx.Response(201, json={"id": "real25"})


class Paged(Upsert):
    """The listing says there are more pages, and the upserted record is added to the first one."""

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == COLLECTION and request.method == "GET":
            rows = self.listing()
            if self.notes.get("real25", {}).get("text") != "REAL":
                rows = [self.notes["real25"], *rows]
            return httpx.Response(200, json=rows, headers={"Link": '<?page=2>; rel="next"'})
        return super()._handle(request)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [
        Upsert(createdAt="2020-01-01T00:00:00"),
        Upsert(createdAt="Wed, 01 Jan 2020 00:00:00 GMT"),
        Upsert(dateAdded=OLD),
        SummaryWithoutStamp(createdAt=OLD),
        Preview(subject="REAL THREAD"),
        Restore([], createdAt=OLD),
        Restore(["real3"], createdAt=OLD),
        Restore([]),
        Paged(),
    ],
    ids=["no-zone", "rfc-date", "date-added", "summary", "preview", "restore-empty", "restore-grew",
         "restore-no-stamp", "says-it-is-paged"],
)  # fmt: skip
async def test_should_leave_and_record_a_record_that_was_there_before(app):
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes
    left = result["summary"]["test_data_left_at"]
    assert [e["url"].endswith("/real25") for e in left] == [True]


class Renames(CrudApp):
    """Stores the sent text under another name."""

    def __init__(self, status: int) -> None:
        super().__init__()
        self.status = status

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.count += 1
        rid = f"n{self.count}"
        self.notes[rid] = {"id": rid, "ownerId": user, "content": body.get("text") or body.get("name")}
        self.made.append(dict(self.notes[rid]))
        return httpx.Response(self.status, json=self.notes[rid])


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 201])
async def test_should_delete_every_object_that_shows_the_marker_under_another_name(status):
    app = Renames(status)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert len(app.made) > 1 and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []
