"""The browser crawl inside a whole live scan, through the guarded client."""

from __future__ import annotations

import pytest

from tests.browser.test_browser_crawl import DONE, ENV, REQUEST, Broker
from tests.live.support import database, guarded_scan, runs, stored


@pytest.mark.asyncio
async def test_the_crawl_is_a_stage_of_the_scan_and_reports_what_it_saw(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl")
    monkeypatch.setattr(ENV, lambda: Broker(tmp_path, [{**REQUEST, "identity": "anonymous"}, DONE]))
    db = database()
    await guarded_scan(db, enable_browser_crawl=True)
    entry = runs(db)["BrowserCrawl"]
    assert entry["status"] == "completed", entry
    assert entry["crawl"]["routes"] == 1
    assert [r["template"] for r in db.api_observed_routes.docs] == ["/api/orders/{id}"]
    assert stored(db)["status"] == "completed"


@pytest.mark.asyncio
async def test_a_crawl_with_no_browser_makes_the_scan_partial(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl")
    monkeypatch.setattr(ENV, lambda: None)
    db = database()
    await guarded_scan(db, enable_browser_crawl=True)
    assert runs(db)["BrowserCrawl"]["status"] == "failed"
    assert stored(db)["scan_completeness"] == "PARTIAL"
