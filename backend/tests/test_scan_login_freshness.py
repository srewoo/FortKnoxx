"""On an application with one session per user, every stage must use the newest login."""

from __future__ import annotations

import json
import socket
from types import SimpleNamespace

import httpx
import pytest

from tests.test_dast_orchestrator import _MemCol

BASE = "https://app.test"


class _Col(_MemCol):
    async def insert_one(self, doc):
        self.docs.append(doc)


class _DB(SimpleNamespace):
    def __getitem__(self, key):
        return self.__dict__.setdefault(key, _Col())

    __getattr__ = __getitem__


class _OneSession:
    """A new login ends the user's previous one."""

    def __init__(self) -> None:
        self.live: dict[str, str] = {}
        self.issued = 0

    def valid(self, authorization: str | None) -> bool:
        return (authorization or "")[7:] in self.live.values()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/login":
            body = json.loads(request.content)
            if body.get("password") != "pw":
                return httpx.Response(401, json={})
            self.issued += 1
            self.live[body["email"]] = f"t{self.issued}"
            return httpx.Response(200, json={"token": self.live[body["email"]]})
        if path == "/graphql":
            return httpx.Response(200, json={"data": {"__typename": "Query"}})
        token = request.headers.get("authorization", "")[7:]
        if path not in ("/api/me", "/api/notes"):
            return httpx.Response(404)
        user = next((name for name, live in self.live.items() if live == token), None)
        if user is None:
            return httpx.Response(401, json={})
        return httpx.Response(200, json={"username": user} if path == "/api/me" else [])


def _record(monkeypatch, app, used: dict[str, bool]) -> tuple[object, object]:
    """Note, at the moment each stage starts, whether the credentials it was given still work."""
    from engines.specialized.graphql_ws_scanner import GraphQLScanner
    from engines.specialized.nosql_probe import NoSqlProbe

    async def nosql(self, *args, headers=None, **kwargs):
        used["NoSqlProbe"] = app.valid((headers or {}).get("Authorization"))
        return []

    async def graphql(self, url, headers=None, **kwargs):
        used["GraphQLScanner"] = app.valid((headers or {}).get("Authorization"))
        return []

    monkeypatch.setattr(NoSqlProbe, "probe", nosql)
    monkeypatch.setattr(GraphQLScanner, "scan", graphql)

    def token(cfg):
        return f"Bearer {cfg['bearer_token']}"

    class _Zap:
        async def scan_target(self, *args, auth_config=None, **kwargs):
            used["ZAP"] = app.valid(token(auth_config))
            return []

    class _Schemathesis:
        async def scan_identities(self, *, identities, **kwargs):
            used["Schemathesis"] = all(app.valid(i["headers"]["Authorization"]) for i in identities)
            return {"findings": [], "executability": {}}

    return _Zap(), _Schemathesis()


@pytest.mark.asyncio
@pytest.mark.parametrize("access_suite", [False, True])
async def test_every_stage_after_the_login_check_uses_a_session_that_still_works(monkeypatch, access_suite):
    import services.dast_orchestrator as orch
    from engines.api_testing.identities import Identity, parse_recipe
    from engines.api_testing.recipes import login
    from services.live_identities import auth_config

    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", a[1]))],
    )

    async def routes(db, repo_id):
        return [("GET", "/api/me"), ("GET", "/api/notes")]

    monkeypatch.setattr("services.scan_logins.known_routes", routes)
    monkeypatch.setattr("engines.api_testing.scan_access.known_routes", routes)
    app, used = _OneSession(), {}
    zap, schemathesis = _record(monkeypatch, app, used)
    db = _DB(scans=_Col())
    db.scans.docs.append({"id": "s", "repo_id": "r", "status": "queued"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
        configs = []
        for name in ("ann", "bob"):
            recipe = {
                "kind": "json_login",
                "login_url": f"{BASE}/api/login",
                "username": name,
                "password": "pw",
            }
            identity = Identity(name, recipe=parse_recipe(recipe))
            configs.append(auth_config(identity, await login(identity.recipe, client)))  # as at job start
        await orch.run_dast_scan(
            db, scan_id="s", repo_id="r", target_url=BASE, http_client=client, max_crawl_pages=1,
            auth_config=configs[0], secondary_auth_config=configs[1], enable_nosql=True,
            enable_access_suite=access_suite, zap_scanner=zap, schemathesis_scanner=schemathesis,
            openapi_url=f"{BASE}/openapi.json",
        )  # fmt: skip
    assert used == dict.fromkeys(["NoSqlProbe", "GraphQLScanner", "ZAP", "Schemathesis"], True)
