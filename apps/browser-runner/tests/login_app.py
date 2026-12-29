"""A small application with the kinds of login a plain HTTP client cannot do.

Standard library only, so both the runner's and the backend's tests can start it.
It counts what reached it, so a test can show that something did NOT.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from login_pages import PAGES

USER, PASSWORD = "alice@example.test", "correct horse 42!"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"
TOKEN, SESSION = "tok-signed-in-7f3a", "sess-signed-in-9c1b"


def code_at(now: float) -> str:
    digest = hmac.new(base64.b32decode(TOTP_SECRET), struct.pack(">Q", int(now) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000).zfill(6)


class LoginApp:
    def __init__(self) -> None:
        self.hits: list[tuple[str, str]] = []  # (method, path)
        self.logins: list[dict[str, str]] = []  # every credential submission
        self.idp_url = ""  # set by a test that uses another server as identity provider
        self.offsite_url = ""
        self.back_port = ""  # where this server, as identity provider, sends the user back
        self.port = 0


class _Handler(BaseHTTPRequestHandler):
    app: LoginApp

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, body: str, kind: str = "text/html", headers: list[tuple[str, str]] = ()) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, payload: object, headers: list[tuple[str, str]] = ()) -> None:
        self._send(status, json.dumps(payload), "application/json", headers)

    def _redirect(self, where: str, headers: list[tuple[str, str]] = ()) -> None:
        self._send(302, "", headers=[("Location", where), *headers])

    def _signed_in(self) -> bool:
        bearer = self.headers.get("Authorization") == f"Bearer {TOKEN}"
        return bearer or f"sid={SESSION}" in (self.headers.get("Cookie") or "")

    def _session_cookie(self) -> list[tuple[str, str]]:
        return [("Set-Cookie", f"sid={SESSION}; Path=/; HttpOnly")]

    def do_GET(self) -> None:  # noqa: N802
        self.app.hits.append(("GET", self.path))
        url = urlsplit(self.path)
        if url.path == "/api/me":
            if not self._signed_in():
                return self._json(401, {"error": "sign in"})
            return self._json(200, {"email": USER, "id": "u1"})
        if url.path == "/sso/start":
            return self._redirect(f"{self.app.idp_url}/idp/login")
        if url.path == "/sso/callback" and parse_qs(url.query).get("code") == ["granted"]:
            return self._redirect("/dashboard", self._session_cookie())
        if url.path == "/dashboard":
            return self._send(200, PAGES["dashboard"]) if self._signed_in() else self._redirect("/login")
        page = PAGES.get(url.path.lstrip("/"))
        if page is None:
            return self._send(404, "not found")
        headers = [("Set-Cookie", "visitor=guest; Path=/")]
        page = page.replace("__OFFSITE__", self.app.offsite_url).replace("__BACK__", self.app.back_port)
        return self._send(200, page, headers=headers)

    def _form(self) -> dict[str, str]:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if "json" in (self.headers.get("Content-Type") or ""):
            return json.loads(raw)
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_POST(self) -> None:  # noqa: N802
        self.app.hits.append(("POST", self.path))
        form = self._form()
        self.app.logins.append(form)
        right = form.get("email") == USER and form.get("password") == PASSWORD
        if self.path == "/api/login":
            return self._json(200, {"token": TOKEN}) if right else self._json(401, {"error": "Wrong password"})
        if self.path == "/session":
            return self._redirect("/dashboard", self._session_cookie()) if right else self._send(200, PAGES["cookie-retry"])
        if self.path == "/totp/password":
            return self._send(200, PAGES["totp-code"]) if right else self._send(200, PAGES["cookie-retry"])
        if self.path == "/totp/code":
            good = form.get("code") in (code_at(time.time()), code_at(time.time() - 30))
            return self._redirect("/dashboard", self._session_cookie()) if good else self._send(200, PAGES["totp-code"])
        if self.path == "/idp/session":
            back = f"http://app.test:{form.get('back')}/sso/callback?code=granted"
            return self._redirect(back) if right else self._send(200, PAGES["cookie-retry"])
        return self._send(404, "not found")


@contextmanager
def serve(app: LoginApp, host: str = "127.0.0.1", port: int = 0) -> Iterator[LoginApp]:
    server = ThreadingHTTPServer((host, port), type("H", (_Handler,), {"app": app}))
    server.daemon_threads = True
    app.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield app
    finally:
        server.shutdown()
        server.server_close()
