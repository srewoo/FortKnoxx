"""One rule for "this answer is a listing of the collection": one list whose rows carry ids."""

from __future__ import annotations

import httpx
import pytest

from tests.api_testing.crud_app import COLLECTION, CrudApp, routes
from tests.api_testing.test_cleanup_listing_shapes import WarmingUp, Wrapped
from tests.api_testing.write_path_support import run_suite


class Spelled(Wrapped):
    """As ``Wrapped``; ``None`` is sent as the JSON ``null``, not as an empty body."""

    def _handle(self, request: httpx.Request) -> httpx.Response:
        response = super()._handle(request)
        if response.content == b"" and request.method == "GET" and response.status_code == 200:
            return httpx.Response(200, content=b"null", headers={"content-type": "application/json"})
        return response


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wrap",
    [
        lambda rows: {"value": rows},
        lambda rows: {"@odata.context": "$metadata#Notes", "value": rows},
        lambda rows: {"payload": rows},
        lambda rows: {"hydra:member": rows, "hydra:totalItems": len(rows)},
        lambda rows: {"edges": [{"node": n} for n in rows], "pageInfo": {"hasNextPage": False}},
        lambda rows: {"myNotes": rows},
        lambda rows: {"data": rows or None},
        lambda rows: rows or None,
        lambda rows: {"data": {"value": rows}, "meta": {}},
        lambda rows: {"notes": rows, "tags": [{"id": "1"}]} if rows else [],
        lambda rows: {"success": True, "code": 200, "data": rows},
        lambda rows: {"data": rows, "errors": []},
        lambda rows: {"data": rows, "links": [], "meta": {"total": len(rows)}},
    ],
    ids=["odata", "odata-context", "payload", "hydra", "relay", "own-key", "nil-data", "nil-bare",
         "wrapped", "named-beside-sibling", "success-flag", "empty-errors", "laravel-links"],
)  # fmt: skip
async def test_should_clean_up_fully_behind_any_single_list_listing(wrap):
    app = Spelled(wrap)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert len(app.made) > 1 and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        {"notices": [{"level": "info", "text": "warming up"}]},
        {"detail": [{"msg": "warming up"}]},
        [{"msg": "warming up"}],
        {"data": [], "message": "warming up"},
        {"items": [], "status": "loading"},
        {"data": None, "message": "warming up"},
        {"data": {"items": []}, "message": "warming up"},
        {"items": [], "facets": []},
    ],
    ids=["notices", "detail", "bare-detail", "empty-message", "empty-status", "nil-message",
         "wrapped-empty-message", "two-lists"],
)  # fmt: skip
async def test_should_delete_nothing_after_an_answer_that_is_not_a_listing(answer):
    app = WarmingUp(answer)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes
    assert any(e["url"].endswith("/real25") for e in result["summary"]["test_data_left_at"])


class FreshLoading(CrudApp):
    """An empty listing that also says something is not trusted, even from an honest application."""

    def _handle(self, request: httpx.Request) -> httpx.Response:
        response = super()._handle(request)
        if request.url.path == COLLECTION and request.method == "GET" and response.status_code == 200:
            return httpx.Response(200, json={"data": response.json(), "message": "ok"})
        return response


@pytest.mark.asyncio
async def test_should_leave_and_report_when_an_empty_listing_carries_a_message():
    app = FreshLoading()
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert len(app.made) == 1 and len(app.notes) == 1
    assert result["summary"]["test_data_left_at"]
