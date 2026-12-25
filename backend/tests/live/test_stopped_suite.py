"""A scan stopped inside a test that writes says so, and warns about what may be left (review D3)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from services import scan_control
from tests.live.app_fixture import USERS, Posts, with_routes
from tests.live.support import database, guarded_scan, runs, scan, stored


def _stop_at_write(app: Posts, number: int, stop) -> callable:
    writes = []

    def handler(request: httpx.Request) -> httpx.Response:
        response = app(request)
        if request.method == "POST" and request.url.path == "/api/posts":
            writes.append(request)
            if len(writes) == number:
                stop()
        return response

    return handler


@pytest.mark.asyncio
@pytest.mark.parametrize("number", [1, 3])
async def test_should_warn_about_test_data_when_cancelled_during_the_access_suite(number):
    app = Posts()
    db = with_routes(database())
    handler = _stop_at_write(app, number, lambda: scan_control.request_cancel("s1"))

    result = await guarded_scan(db, handler, enable_access_suite=True, **USERS)

    assert result["status"] == "cancelled"
    assert runs(db)["AccessSuite"]["status"] == "partial"
    assert "while the access-control suite was running" in stored(db)["error_message"]
    assert stored(db)["access_suite"]["status"] == "partial"
    assert app.objects  # the cancel stopped the cleanup too
    assert any("may be left on the target" in w and "/api/posts" in w for w in stored(db)["warnings"])


@pytest.mark.asyncio
async def test_should_warn_when_a_queued_task_is_stopped_during_the_access_suite():
    def stop() -> None:
        raise asyncio.CancelledError

    db = with_routes(database())
    db.scans.docs[0]["job"] = {"kind": "live"}

    with pytest.raises(asyncio.CancelledError):
        await guarded_scan(db, _stop_at_write(Posts(), 1, stop), enable_access_suite=True, **USERS)

    assert any("may be left on the target" in w for w in stored(db)["warnings"])


@pytest.mark.asyncio
async def test_should_keep_that_warning_when_the_scan_is_run_again():
    db = database()
    db.scans.docs[0]["warnings"] = ["Test data may be left on the target: /api/posts"]

    await scan(db)

    assert stored(db)["warnings"] == ["Test data may be left on the target: /api/posts"]


@pytest.mark.asyncio
async def test_should_not_warn_about_data_when_nothing_was_written(monkeypatch):
    async def suite(db, **kwargs):
        scan_control.request_cancel("s1")
        raise RuntimeError("stopped")

    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)
    db = database()

    result = await scan(db, enable_access_suite=True, **USERS)

    assert result["status"] == "cancelled"
    assert not stored(db).get("warnings")
