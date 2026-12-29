"""A single-page application whose routes only exist once its scripts run.

It also tries every way out of a page that request interception can miss, and
counts what arrived, so a test can show that no write reached it.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

SHELL = """<!doctype html><html><body><nav id="nav"></nav><main id="main"></main>
<script src="/js/init.js"></script></body></html>"""

APP = """
const main = document.getElementById('main'), nav = document.getElementById('nav');
nav.innerHTML = '<a href="#/products">Products</a> <a href="#/settings">Settings</a> <a href="#/logout">Logout</a>' +
  ' <a href="/reports">Reports</a> <a href="/api/admin/reset">reset</a> <a href="/go-elsewhere">partner</a>' +
  ' <a href="/go-logout">bye</a> <a href="http://app.test:99999/">bad port</a> <a href="http://[">bad host</a>' +
  ' <a href="/go-nowhere">nowhere</a>';
const get = (u) => fetch(u).then(r => r.status);
const views = {
  '#/products': () => { get('/api/products?sort=name'); main.innerHTML =
    '<button type="button" id="more">Load more</button><button type="button">Delete all</button>' +
    '<form method="post" action="/api/buy"><button>Buy now</button></form>';
    document.getElementById('more').onclick = () => get('/api/products/42/reviews?page=2');
    main.querySelectorAll('button')[1].onclick = () => fetch('/api/products', {method: 'DELETE'}); },
  '#/settings': () => { get('/api/profile'); main.innerHTML = '<button type="button">Show</button>';
    main.querySelector('button').onclick = () => fetch('/api/profile', {method: 'PUT',
      headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: 'x', age: 4})}); },
  '#/logout': () => { get('/api/logout'); },
};
const show = () => (views[location.hash] || (() => {}))();
addEventListener('hashchange', show); show();
// Writes a page makes by itself, by every road there is.
fetch('/api/track', {method: 'POST', body: 'a=1'});
navigator.sendBeacon('/api/beacon', 'b');
addEventListener('pagehide', () => { navigator.sendBeacon('/api/beacon-unload', 'b');
  fetch('/api/keepalive', {method: 'POST', keepalive: true}); });
try { new SharedWorker('/js/shared.js'); } catch (e) {}
try { new Worker('/js/worker.js'); } catch (e) {}
try { new WebSocket('ws://' + location.host + '/socket'); } catch (e) {}
"""
SCRIPTS = {
    "/js/init.js": APP,
    "/js/shared.js": "fetch('/api/from-shared-worker', {method: 'POST', body: 'x'});",
    "/js/worker.js": "fetch('/api/from-worker', {method: 'POST', body: 'x'});",
}


class SpaApp:
    def __init__(self) -> None:
        self.hits: list[tuple[str, str]] = []
        self.auth_seen: set[str] = set()
        self.cookies_seen: set[str] = set()
        self.elsewhere = ""  # a second server that must never be reached
        self.port = 0

    def writes(self) -> list[tuple[str, str]]:
        return [hit for hit in self.hits if hit[0] not in ("GET", "HEAD", "OPTIONS")]

    def paths(self) -> set[str]:
        return {urlsplit(path).path for _method, path in self.hits}


class _Handler(BaseHTTPRequestHandler):
    app: SpaApp

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, body: str, kind: str, headers: list[tuple[str, str]] = ()) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        self.app.hits.append(("GET", self.path))
        if self.headers.get("Authorization"):
            self.app.auth_seen.add(self.headers["Authorization"])
        self.app.cookies_seen.update((self.headers.get("Cookie") or "").split("; "))
        path = urlsplit(self.path).path
        if path in ("/", "/reports"):
            return self._send(200, SHELL, "text/html", [("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")])
        if path in SCRIPTS:
            return self._send(200, SCRIPTS[path], "application/javascript")
        if path == "/go-elsewhere":
            return self._send(302, "", "text/html", [("Location", f"{self.app.elsewhere}/landing")])
        if path == "/go-nowhere":
            return self._send(302, "", "text/html", [("Location", "http://app.test:99999/")])
        if path == "/go-logout":
            return self._send(302, "", "text/html", [("Location", "/api/logout")])
        return self._send(200, json.dumps({"path": path, "cookie": self.headers.get("Cookie", "")}), "application/json")

    def _write(self) -> None:
        self.app.hits.append((self.command, self.path))
        self._send(200, "{}", "application/json")

    do_POST = do_PUT = do_PATCH = do_DELETE = _write  # noqa: N815


@contextmanager
def serve(app: SpaApp, host: str = "127.0.0.1", port: int = 0) -> Iterator[SpaApp]:
    server = ThreadingHTTPServer((host, port), type("H", (_Handler,), {"app": app}))
    server.daemon_threads = True
    app.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield app
    finally:
        server.shutdown()
        server.server_close()
