"""A browser crawl as a stage of a live scan; a stand-in takes the container's place."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from engines.api_testing.browser import scan_contract
from engines.api_testing.browser.events import read_events
from services import live_discovery
from services.api_catalog import known_routes
from services.live_context import LiveContext
from services.scanner_broker import BrokerRunResult, ScannerBrokerClient
from tests.api.memdb import MemDB
from tests.browser.kit import app_api, guarded

ENV = "services.live_discovery.broker_from_env"
REQUEST = {"kind": "request", "identity": "primary", "method": "GET", "path": "/api/orders/42",
           "query_names": [], "header_names": ["accept"], "body_type": "", "body_fields": {},
           "trigger": "load", "held": None, "status": 200, "page": "/"}  # fmt: skip
WRITE = {**REQUEST, "method": "POST", "path": "/api/orders", "held": "write", "status": None,
         "body_type": "application/json", "body_fields": {"qty": "number"}}  # fmt: skip
NAMED = {**REQUEST, "path": "/logout", "held": "side_effect_name", "status": None}
DONE = {"kind": "done", "sandboxed": True, "failure": None, "blocked_hosts": {"cdn.test": 2},
        "unrouted_blocked": 0, "identities": [
            {"name": "anonymous", "loaded": True, "stopped_by": None, "pages": 1, "routes": 0,
             "ui_signed_in": "unknown", "reason": None},
            {"name": "primary", "loaded": True, "stopped_by": None, "pages": 2, "routes": 3,
             "ui_signed_in": "unknown", "reason": None}]}  # fmt: skip


def test_the_crawl_job_is_the_same_on_both_sides():
    path = Path(__file__).resolve().parents[3] / "apps/browser-runner/src/fkx_browser"
    package = importlib.util.spec_from_file_location(
        "runner_copy", path / "__init__.py", submodule_search_locations=[str(path)]
    )
    sys.modules["runner_copy"] = importlib.util.module_from_spec(package)
    package.loader.exec_module(sys.modules["runner_copy"])
    theirs = importlib.import_module("runner_copy.scan_contract")
    for name in ("CrawlJob", "CrawlIdentity", "Candidate", "XssJob"):
        ours, runner = getattr(scan_contract, name), getattr(theirs, name)
        assert ours.model_json_schema() == runner.model_json_schema(), name


class Broker(ScannerBrokerClient):
    def __init__(self, root: Path, events: list, *, timed_out: bool = False) -> None:
        super().__init__("http://broker.invalid", "token", root)
        self.events, self.timed_out, self.jobs = events, timed_out, []

    async def run(self, profile, job_dir, args, *, timeout_s):
        assert (profile, args) == ("browser-scan", ["/job"])
        self.jobs.append(json.loads((job_dir / "job.json").read_text()))
        (job_dir / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in self.events))
        return BrokerRunResult(0, self.timed_out, "", "")


class Run:
    findings: list = []


async def crawl(monkeypatch, tmp_path, events, *, db=None, production=False, **broker):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl")
    fake = Broker(tmp_path, events, **broker)
    monkeypatch.setattr(ENV, lambda: fake)
    db = db or MemDB()
    if production:
        await db.repositories.insert_one({"id": "r1", "target_environment": "production"})
    async with guarded(app_api) as client:
        ctx = LiveContext(db=db, scan_id="s1", repo_id="r1", target_url="http://app.test/",
                          enable_browser_crawl=True, http_client=client,
                          auth_config={"bearer_token": "tok-1", "cookie": "a=1"})  # fmt: skip
        outcome = await live_discovery.plan(ctx, Run())()
    return outcome, ctx, fake, db


@pytest.mark.asyncio
async def test_what_the_pages_asked_for_feeds_the_probes_and_the_route_inventory(monkeypatch, tmp_path):
    outcome, ctx, broker, db = await crawl(monkeypatch, tmp_path, [REQUEST, WRITE, NAMED, DONE])
    assert outcome.status == "completed"
    assert ctx.harvested == ["/api/orders/{id}"]  # reads only: probes must not GET what was held
    assert sorted(await known_routes(db, "r1")) == [("GET", "/api/orders/{id}"), ("POST", "/api/orders")]
    report = outcome.extra["crawl"]
    assert report["held_writes"] == 1 and report["held_by_name"] == 1
    assert report["blocked_hosts"] == {"cdn.test": 2}
    job = broker.jobs[0]
    assert [i["name"] for i in job["identities"]] == ["anonymous", "primary"]
    assert job["identities"][1]["headers"] == {"Authorization": "Bearer tok-1"}
    assert job["identities"][1]["cookies"] == [{"name": "a", "value": "1", "path": "/"}]
    assert job["pins"] == [{"host": "app.test", "port": 80, "ip": "10.1.2.3", "kind": "target"}]
    assert job["click"] is True and not list(tmp_path.iterdir())  # the job's tokens are removed


@pytest.mark.asyncio
async def test_the_observed_routes_count_only_while_the_feature_is_on(monkeypatch, tmp_path):
    *_, db = await crawl(monkeypatch, tmp_path, [REQUEST, DONE])
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert await known_routes(db, "r1") == []


@pytest.mark.asyncio
async def test_nothing_is_clicked_on_production(monkeypatch, tmp_path):
    _, _, broker, _ = await crawl(monkeypatch, tmp_path, [REQUEST, DONE], production=True)
    assert broker.jobs[0]["click"] is False


@pytest.mark.parametrize("change", [{"loaded": False, "reason": "credentials_rejected"},
                                    {"stopped_by": "max_pages"}])  # fmt: skip
@pytest.mark.asyncio
async def test_a_crawl_that_did_not_see_everything_is_not_completed(monkeypatch, tmp_path, change):
    done = {**DONE, "identities": [DONE["identities"][0], {**DONE["identities"][1], **change}]}
    outcome, *_ = await crawl(monkeypatch, tmp_path, [REQUEST, done])
    assert outcome.status == "partial" and "primary" in outcome.reason


@pytest.mark.asyncio
async def test_a_crawl_cut_off_by_its_timeout_keeps_what_it_saw(monkeypatch, tmp_path):
    outcome, ctx, *_ = await crawl(monkeypatch, tmp_path, [REQUEST], timed_out=True)
    assert outcome.status == "partial" and ctx.harvested == ["/api/orders/{id}"]


@pytest.mark.parametrize("events", [[], [{**DONE, "failure": "sandbox_unavailable", "identities": []}]])
@pytest.mark.asyncio
async def test_a_crawl_that_saw_nothing_failed(monkeypatch, tmp_path, events):
    outcome, *_ = await crawl(monkeypatch, tmp_path, events)
    assert outcome.status == "failed" and outcome.reason


def test_what_the_container_wrote_is_hostile_input(tmp_path):
    lines = [json.dumps(REQUEST), "not json", json.dumps({**REQUEST, "path": "http://evil.test/"}),
             json.dumps({**REQUEST, "identity": "admin"}), json.dumps({**REQUEST, "extra": 1})]  # fmt: skip
    (tmp_path / "events.jsonl").write_text("\n".join(lines))
    requests, done, rejected = read_events(tmp_path, {"anonymous", "primary"})
    assert [r.path for r in requests] == ["/api/orders/42"] and done is None and rejected == 4
    (tmp_path / "events.jsonl").unlink()
    (tmp_path / "events.jsonl").symlink_to("/etc/hosts")
    assert read_events(tmp_path, {"primary"}) == ([], None, 0)


@pytest.mark.asyncio
async def test_an_unrequested_or_switched_off_crawl(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    ctx = LiveContext(db=MemDB(), scan_id="s", repo_id="r", target_url="http://app.test/")
    assert live_discovery.plan(ctx, Run()) is None
    ctx.enable_browser_crawl = True
    assert "off" in live_discovery.plan(ctx, Run())


def test_static_files_are_not_routes():
    from engines.api_testing.browser.events import CrawlRequest
    from services.observed_routes import as_routes

    seen = [
        CrawlRequest(kind="request", identity="anonymous", method="GET", path=path, query_names=[], header_names=[],
                     body_type="", body_fields={}, trigger="load", held=None, status=200, page="/")
        for path in ("/main.js", "/logo.PNG", "/api/items", "/i18n/en.json")
    ]  # fmt: skip
    assert [r["template"] for r in as_routes(seen, lambda path: path)] == ["/api/items", "/i18n/en.json"]
