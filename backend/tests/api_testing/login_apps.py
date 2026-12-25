"""Small applications that behave like real ones at sign-in, including the awkward ways."""

from __future__ import annotations

import json
from html import escape
from urllib.parse import parse_qsl

import httpx

from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client

BASE = "https://app.test"
PEOPLE = {"ann": "pw-ann", "bob": "pw-bob"}
IDS = {"ann": "1", "bob": "2"}
ROUTES = [("GET", "/account"), ("GET", "/api/notes"), ("GET", "/api/notes/{id}")]


def client_for(app) -> httpx.AsyncClient:
    policy = EgressPolicy(scan_id="s", allowed_hosts={"app.test"}, resolver=lambda h, p: ["93.184.216.34"],
                          rate_per_s=10000, burst=10000)  # fmt: skip
    return build_client(policy, inner=httpx.MockTransport(app))


def form_recipe(name: str, password: str | None = None, **extra) -> dict:
    return {"kind": "form_login", "login_url": f"{BASE}/login", "username": name,
            "password": password or PEOPLE.get(name, "x"), **extra}  # fmt: skip


def json_recipe(name: str, password: str | None = None, **extra) -> dict:
    return {"kind": "json_login", "login_url": f"{BASE}/api/login", "username": name,
            "username_field": "username", "password": password or PEOPLE.get(name, "x"), **extra}  # fmt: skip


def _cookie(request: httpx.Request, name: str) -> str | None:
    pairs = (p.split("=", 1) for p in request.headers.get("Cookie", "").split(";") if "=" in p)
    return {k.strip(): v for k, v in pairs}.get(name)


class SiteApp:
    """A server-rendered site: ``sid`` cookie from the first visit, form login, protected pages.

    ``wrong``: what a wrong password gets: ``redirect`` (back to the login page), ``form`` (200 with
    the form again), ``quiet`` (200 text without a form) or ``home`` (302 to "/", like a success).
    ``logged_out``: how protected pages refuse: ``redirect``, ``form``, ``forbidden_form``, ``anonymous``
    (the visitor's page) or ``empty`` (200 ``{}``, which only asking for the account page shows up).
    ``drop_after``: the session ends after this many protected requests (once per login, ``drops`` times).
    """

    def __init__(self, wrong: str = "redirect", *, logged_out: str = "redirect", drop_after: int = 0,
                 drops: int = 1, locked_after: int = 0, open_notes: bool = False) -> None:  # fmt: skip
        self.wrong, self.logged_out = wrong, logged_out
        self.drop_after, self.drops, self.locked_after = drop_after, drops, locked_after
        self.open_notes = open_notes  # the flaw: any signed-in user reads any note
        self.sessions: dict[str, str | None] = {}
        self.used: dict[str, int] = {}
        self.attempts: list[tuple[str, str]] = []
        self.failures = 0
        self.relogin_refused = False

    def form(self) -> str:
        return ('<form method="post" action="/login"><input type="hidden" name="_csrf" value="t0k">'
                '<input name="username"><input type="password" name="password"><button>Sign in</button></form>')  # fmt: skip

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, sid = request.url.path, _cookie(request, "sid")
        if path == "/login":
            return self._login(request, sid)
        user = self.sessions.get(sid or "")
        note = path.removeprefix("/api/notes/") if path.startswith("/api/notes/") else None
        if path not in ("/account", "/api/notes") and note is None:
            return httpx.Response(200, html="<h1>Welcome</h1>") if path == "/" else httpx.Response(404)
        if user and self.drop_after and self.drops:
            self.used[sid] = self.used.get(sid, 0) + 1
            if self.used[sid] > self.drop_after:
                self.drops -= 1
                user = self.sessions[sid] = None
        if not user:
            return self._refuse(path)
        if path == "/api/notes":
            return httpx.Response(
                200, json=[{"id": IDS[user], "owner": IDS[user], "text": f"private to {user}"}]
            )
        if note is None:
            return httpx.Response(
                200, html=f"<p>Signed in as {escape(user)}</p><a href='/logout'>Log out</a>"
            )
        owner = next((n for n, i in IDS.items() if i == note), None)
        if owner is None:
            return httpx.Response(404, json={"error": "not found"})
        if owner != user and not self.open_notes:
            return httpx.Response(403, json={"error": "denied"})
        return httpx.Response(200, json={"id": note, "owner": IDS[owner], "text": f"private to {owner}"})

    def _refuse(self, path: str) -> httpx.Response:
        if self.logged_out == "empty" and path != "/account":
            return httpx.Response(200, json={})
        if self.logged_out == "redirect":
            return httpx.Response(302, headers={"Location": "/login?next=%2Faccount"})
        if self.logged_out in ("anonymous", "empty"):
            return httpx.Response(200, html="<h1>Welcome, guest</h1>")
        return httpx.Response(403 if self.logged_out == "forbidden_form" else 200, html=self.form())

    def _login(self, request: httpx.Request, sid: str | None) -> httpx.Response:
        fresh = sid or f"s{len(self.sessions) + 1}"
        headers = {} if sid else {"Set-Cookie": f"sid={fresh}; Path=/"}
        self.sessions.setdefault(fresh, None)
        if request.method == "GET":
            return httpx.Response(200, html=self.form(), headers=headers)
        data = dict(parse_qsl(request.content.decode()))
        name, password = data.get("username", ""), data.get("password", "")
        self.attempts.append((name, password))
        if self.locked_after and self.failures >= self.locked_after:
            return httpx.Response(429, html="Too many attempts", headers=headers)
        if data.get("_csrf") != "t0k":
            return httpx.Response(403, html="bad token", headers=headers)
        if PEOPLE.get(name) == password and not self.relogin_refused:
            new = f"s{len(self.sessions) + 1}"
            self.sessions[new] = name
            return httpx.Response(302, headers={"Location": "/", "Set-Cookie": f"sid={new}; Path=/"})
        self.failures += 1
        if self.wrong == "redirect":
            return httpx.Response(302, headers={**headers, "Location": "/login?error=1"})
        if self.wrong == "form":
            return httpx.Response(200, html="<p>Invalid password</p>" + self.form(), headers=headers)
        if self.wrong == "home":
            return httpx.Response(302, headers={**headers, "Location": "/"})
        return httpx.Response(200, html="<p>Invalid password</p>", headers=headers)


class TokenApp:
    """A JSON API: ``POST /api/login`` answers with a bearer token."""

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/login" and request.method == "POST":
            body = json.loads(request.content)
            name, password = body.get("username", ""), body.get("password", "")
            self.attempts.append((name, password))
            if PEOPLE.get(name) != password:
                return httpx.Response(401, json={"error": "bad credentials"})
            return httpx.Response(200, json={"token": f"tok-{name}"})
        user = request.headers.get("Authorization", "").removeprefix("Bearer tok-")
        if path == "/api/me":
            return (httpx.Response(200, json={"id": IDS[user], "username": user}) if user in PEOPLE
                    else httpx.Response(401, json={"error": "no"}))  # fmt: skip
        return httpx.Response(404, json={"error": "not found"})
