"""Injected script must run, and a control in a parameter nothing reads must not."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fkx_browser.contract import Pin
from fkx_browser.scan_contract import Candidate, CrawlIdentity, CrawlJob, XssJob
from fkx_browser.crawl import run_crawl
from fkx_browser.xss import run_xss

pytestmark = pytest.mark.usefixtures("chromium")
Q = "new URLSearchParams(location.search).get('q') || ''"
PAGES = {
    "/": '<a href="/dom?q=a">1</a> <a href="/safe?q=a">2</a> <a href="/#/search?q=a">3</a>'
         "<script>const h = (location.hash.split('?q=')[1] || '').split('&')[0];"
         "if (h) document.body.insertAdjacentHTML('beforeend', decodeURIComponent(h));</script>",
    "/dom": f"<div id=o></div><script>document.getElementById('o').innerHTML = {Q};</script>",
    "/safe": f"<div id=o></div><script>document.getElementById('o').textContent = {Q};</script>",
    "/evil": "<script>const s = decodeURIComponent(location.search); const d = document.createElement('div');"
             "d.innerHTML = s; document.body.appendChild(d);</script>",
    "/csp": f"<div id=o></div><script nonce=abc>document.getElementById('o').innerHTML = {Q};</script>",
}  # fmt: skip
VARIANTS = ["<img src=x onerror={call}>", "';{call};//"]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.partition("?")[0]
        self.send_response(200 if path in PAGES else 404)
        self.send_header("Content-Type", "text/html")
        if path == "/csp":
            self.send_header("Content-Security-Policy", "script-src 'nonce-abc'")
        self.end_headers()
        self.wfile.write(f"<!doctype html><body>{PAGES.get(path, '')}</body>".encode())


@pytest.fixture(scope="module")
def port() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def common(port: int) -> dict:
    return {"pins": [Pin(host="app.test", port=port, ip="127.0.0.1", kind="target")],
            "target_url": f"http://app.test:{port}/", "changes_state": "logout", "side_effect_words": "pay",
            "max_seconds": 120, "requests_per_s": 100}  # fmt: skip


def observe(port: int, tmp_path, *candidates: Candidate) -> dict[int, dict]:
    job = XssJob(candidates=list(candidates), binding="fkx0123456789abcdef", variants=VARIANTS, **common(port))
    import asyncio

    asyncio.run(run_xss(job, tmp_path))
    lines = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert lines[-1]["kind"] == "done" and lines[-1]["sandboxed"]
    return {line["id"]: line for line in lines if line["kind"] == "xss"}


def candidate(number: int, path: str, hash_path: str | None = None) -> Candidate:
    return Candidate(id=number, path=path, hash_path=hash_path, param="q")


def test_dom_sinks_fire_and_escaped_output_does_not(port, tmp_path):
    seen = observe(port, tmp_path, candidate(0, "/dom"), candidate(1, "/safe"), candidate(2, "/", "/search"))
    for number in (0, 2):
        assert seen[number]["variant"] == 0 and not seen[number]["control"]["fired"]
        assert [a["fired"] for a in seen[number]["attacks"]] == [True, True]
    assert seen[1]["reflected"] and seen[1]["variant"] is None


def test_a_page_that_runs_the_whole_address_is_caught_by_the_control(port, tmp_path):
    assert observe(port, tmp_path, candidate(0, "/evil"))[0]["control"]["fired"]


def test_markup_a_policy_stops_is_told_apart(port, tmp_path):
    seen = observe(port, tmp_path, candidate(0, "/csp"))[0]
    assert seen["variant"] is None and seen["csp_blocked"]


def test_the_crawl_reports_the_parameters_it_saw_by_name_only(port, tmp_path):
    import asyncio

    job = CrawlJob(identities=[CrawlIdentity(name="anonymous")], **common(port))
    asyncio.run(run_crawl(job, tmp_path))
    done = json.loads((tmp_path / "events.jsonl").read_text().splitlines()[-1])
    assert {"path": "/dom", "hash_path": None, "params": ["q"]} in done["addresses"]
    assert {"path": "/", "hash_path": "/search", "params": ["q"]} in done["addresses"]
