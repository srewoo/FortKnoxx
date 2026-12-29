"""The crawl: routes come out, no write and no other host goes in."""

from __future__ import annotations

import asyncio
import json

import pytest
from spa_app import SpaApp, serve

from fkx_browser.contract import Pin
from fkx_browser.scan_contract import CrawlIdentity, CrawlJob

pytestmark = pytest.mark.usefixtures("chromium")
CHANGES = r"(?:^|[/_=-])(?:log[-_]?out|delete|reset|drop)"
CLICKS = r"delete|buy|log.?out|submit"


@pytest.fixture(scope="module")
def apps():
    with serve(SpaApp()) as app, serve(SpaApp()) as elsewhere:
        app.elsewhere = f"http://other.test:{elsewhere.port}"
        yield app, elsewhere


def job(app: SpaApp, elsewhere: SpaApp, **over: object) -> CrawlJob:
    values = {
        "pins": [Pin(host="app.test", port=app.port, ip="127.0.0.1", kind="target"),
                 # pinned on purpose: only the gate's own rule keeps the browser away from it
                 Pin(host="other.test", port=elsewhere.port, ip="127.0.0.1", kind="resource")],
        "target_url": f"http://app.test:{app.port}/",
        "identities": [CrawlIdentity(name="primary", headers={"Authorization": "Bearer t1"})],
        "changes_state": CHANGES, "side_effect_words": CLICKS, "max_seconds": 60, "requests_per_s": 200,
    }  # fmt: skip
    return CrawlJob(**{**values, **over})


def crawl(crawl_job: CrawlJob, tmp_path) -> tuple[list[dict], dict]:
    from fkx_browser.crawl import run_crawl

    asyncio.run(run_crawl(crawl_job, tmp_path))
    lines = [json.loads(x) for x in (tmp_path / "events.jsonl").read_text().splitlines()]
    return [x for x in lines if x["kind"] == "request"], lines[-1]


@pytest.fixture(scope="module")
def crawled(apps, tmp_path_factory, request):
    pytest.importorskip("playwright")
    app, elsewhere = apps
    return (*crawl(job(app, elsewhere), tmp_path_factory.mktemp("crawl")), app, elsewhere)


def paths(requests: list[dict], held: str | None = None) -> set[str]:
    return {r["path"] for r in requests if r["held"] == held}


def test_routes_only_the_scripts_know_are_found(crawled):
    requests, done, app, _ = crawled
    assert {"/api/products", "/api/profile", "/api/products/42/reviews"} <= paths(requests)
    assert done["sandboxed"] is True
    assert next(r for r in requests if r["path"] == "/api/products")["query_names"] == ["sort"]


def test_no_write_reaches_the_application_by_any_road(crawled):
    requests, done, app, _ = crawled
    assert app.writes() == []
    assert {"/api/track", "/api/beacon"} <= paths(requests, "write")


def test_a_held_write_is_recorded_with_its_shape_and_no_values(crawled):
    requests, *_ = crawled
    put = next(r for r in requests if r["method"] == "PUT")
    assert (put["held"], put["body_fields"]) == ("write", {"name": "string", "age": "number"})
    assert '"x"' not in json.dumps(requests)


def test_addresses_that_change_state_are_never_opened(crawled):
    requests, _done, app, _ = crawled
    assert not {"/api/logout", "/api/admin/reset"} & app.paths()
    assert "/js/init.js" in app.paths()  # a script's name is not an action


def test_nothing_leaves_for_another_origin(crawled):
    _requests, done, _app, elsewhere = crawled
    assert elsewhere.hits == []
    assert done["blocked_hosts"].get("other.test", 0) >= 1


def test_the_identitys_header_and_the_cookies_travel(crawled):
    *_, app, _elsewhere = crawled
    assert app.auth_seen == {"Bearer t1"}
    assert {"a=1", "b=2"} <= app.cookies_seen


def test_links_that_are_no_address_do_not_end_the_crawl(crawled):
    _requests, done, app, _ = crawled
    assert "/go-nowhere" in app.paths()
    assert done["identities"][0]["loaded"] is True and done["failure"] is None


def test_a_budget_stops_the_crawl_and_is_named(apps, tmp_path):
    app, elsewhere = apps
    _, done = crawl(job(app, elsewhere, max_pages=1), tmp_path)
    assert done["identities"][0]["stopped_by"] == "max_pages"


def test_on_production_nothing_is_clicked(apps, tmp_path):
    app, elsewhere = apps
    requests, _ = crawl(job(app, elsewhere, click=False), tmp_path)
    assert "/api/products/42/reviews" not in paths(requests)


def test_an_application_that_does_not_load_is_not_a_crawl(apps, tmp_path):
    app, elsewhere = apps
    _, done = crawl(job(app, elsewhere, target_url="http://unpinned.test/"), tmp_path)
    assert done["identities"][0]["loaded"] is False


def test_a_user_who_signs_in_with_the_browser_is_crawled_signed_in(app, tmp_path):
    """The login runs in the same container; its storage and headers carry into the crawl."""
    from login_app import PASSWORD, TOKEN, USER

    from fkx_browser.contract import LoginJob

    base = f"http://app.test:{app.port}"
    pins = [Pin(host="app.test", port=app.port, ip="127.0.0.1", kind="target")]
    sign_in = LoginJob(pins=pins, login_url=f"{base}/login", check_origin=base, username=USER, password=PASSWORD,
                       deadline_s=40)  # fmt: skip
    crawl_job = CrawlJob(pins=pins, target_url=f"{base}/login", identities=[CrawlIdentity(name="primary", login=sign_in)],
                         changes_state=CHANGES, side_effect_words=CLICKS, max_seconds=60, max_pages=2)  # fmt: skip
    requests, done = crawl(crawl_job, tmp_path)
    assert done["identities"][0]["ui_signed_in"] == "yes"
    assert TOKEN not in json.dumps(requests) and PASSWORD not in json.dumps(requests)


def test_a_failed_sign_in_is_not_crawled_as_somebody_else(app, tmp_path):
    from fkx_browser.contract import LoginJob

    base = f"http://app.test:{app.port}"
    pins = [Pin(host="app.test", port=app.port, ip="127.0.0.1", kind="target")]
    sign_in = LoginJob(pins=pins, login_url=f"{base}/captcha", check_origin=base, username="u", password="p")
    crawl_job = CrawlJob(pins=pins, target_url=f"{base}/login", identities=[CrawlIdentity(name="primary", login=sign_in)],
                         changes_state=CHANGES, side_effect_words=CLICKS)  # fmt: skip
    requests, done = crawl(crawl_job, tmp_path)
    assert requests == [] and done["identities"][0]["reason"] == "unsupported_captcha"
