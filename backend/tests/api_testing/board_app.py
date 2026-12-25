"""A configurable record API for verdict tests (httpx.MockTransport handler).

Users: ``tA`` → id 1, ``tB`` → id 2, ``tAdmin`` → id 9. Records live at
``/api/posts`` with items at ``/api/posts/{id}``. Each switch is one trait of
a real application, so a test can state exactly what the app under test does.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import re
from typing import Any

import httpx

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client

USERS = {"Bearer tA": "1", "Bearer tB": "2", "Bearer tAdmin": "9"}
A = {"bearer_token": "tA", "user_id": "1"}
B = {"bearer_token": "tB", "user_id": "2"}
ADMIN = {"bearer_token": "tAdmin", "user_id": "9"}
ITEM = ("GET", "/api/posts/{id}")
LIST = ("GET", "/api/posts")
CRUD = [LIST, ITEM, ("POST", "/api/posts"), ("PUT", "/api/posts/{id}"), ("DELETE", "/api/posts/{id}")]


class Board:
    def __init__(
        self,
        *,
        shared: bool = False,  # every signed-in user may read and list every record (by design)
        leaks: bool = False,  # the item read does not check the owner
        admin_reads: bool = True,  # the administrator may read and list everything
        owner_key: str | None = "authorId",
        timestamps: bool = False,
        redacts: bool = False,  # others get 200 with a short view that carries nothing of the record
        echo: bool = False,  # unknown body fields are stored and shown back
        obeys_owner: bool = False,  # a client-sent owner field decides who owns the record
    ) -> None:
        self.shared, self.leaks, self.admin_reads = shared, leaks, admin_reads
        self.owner_key, self.timestamps, self.redacts = owner_key, timestamps, redacts
        self.echo, self.obeys_owner = echo, obeys_owner
        self.records: dict[str, dict[str, Any]] = {}
        self.owners: dict[str, str] = {}
        self.ids = itertools.count(1)
        self.clock = itertools.count(1)
        for user, text in (("1", "alpha's own words"), ("2", "bravo's own words")):
            self.add(user, {"text": text})

    def add(self, user: str, fields: dict[str, Any]) -> dict[str, Any]:
        rid = str(next(self.ids))
        record = {"id": rid, **fields}
        if self.owner_key:
            record[self.owner_key] = user
        self.records[rid], self.owners[rid] = record, user
        return record

    def _may_read(self, user: str, rid: str) -> bool:
        return self.shared or self.owners[rid] == user or (user == "9" and self.admin_reads)

    def _view(self, record: dict[str, Any]) -> dict[str, Any]:
        stamp = {"served_at": next(self.clock)} if self.timestamps else {}
        return {**record, **stamp}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        user = USERS.get(request.headers.get("Authorization", ""))
        path, method = request.url.path, request.method
        item = re.fullmatch(r"/api/posts/(\w+)", path)
        if not path.startswith("/api/posts"):
            return httpx.Response(404, json={"error": "not found"})
        if user is None:
            return httpx.Response(401, json={"error": "sign in"})
        if item is None:
            if method == "POST":
                return self._create(user, json.loads(request.content or b"{}"))
            mine = [self._view(r) for i, r in self.records.items() if self._may_read(user, i)]
            return httpx.Response(200, json=mine)
        return self._item(request, user, item.group(1))

    def _create(self, user: str, body: dict[str, Any]) -> httpx.Response:
        owner = user
        if self.obeys_owner and self.owner_key and body.get(self.owner_key):
            owner = str(body[self.owner_key])
        kept = body if self.echo else {k: v for k, v in body.items() if k in ("text", "title", "comment")}
        kept = {k: v for k, v in kept.items() if k not in ("id", self.owner_key)}
        return httpx.Response(201, json=self.add(owner, kept))

    def _item(self, request: httpx.Request, user: str, rid: str) -> httpx.Response:
        if rid not in self.records:
            return httpx.Response(404, json={"error": "not found"})
        if request.method == "GET":
            if self._may_read(user, rid) or self.leaks:
                return httpx.Response(200, json=self._view(self.records[rid]))
            if self.redacts:
                return httpx.Response(200, json={"notice": "members only"})
            return httpx.Response(403, json={"error": "denied"})
        if self.owners[rid] != user:
            return httpx.Response(403, json={"error": "denied"})
        if request.method == "DELETE":
            del self.records[rid]
            return httpx.Response(204)
        changes = json.loads(request.content or b"{}")
        self.records[rid].update({k: v for k, v in changes.items() if k not in ("id", self.owner_key)})
        return httpx.Response(200, json=self.records[rid])


def client_for(app: Any) -> httpx.AsyncClient:
    policy = EgressPolicy(
        scan_id="s",
        allowed_hosts={"app.test"},
        resolver=lambda h, p: ["93.184.216.34"],
        rate_per_s=10000,
        burst=10000,
    )
    return build_client(policy, inner=httpx.MockTransport(app))


def run(app: Any, routes: list[tuple[str, str]], **config: Any) -> dict[str, Any]:
    async def go() -> dict[str, Any]:
        async with client_for(app) as client:
            cfg = {"primary_auth": A, "secondary_auth": B, **config}
            return await run_access_tests(
                AccessRunConfig(base_url="https://app.test", routes=routes, **cfg), client
            )

    return asyncio.run(go())


def confirmed(result: dict[str, Any]) -> set[str]:
    return {f["test_id"] for f in result["findings"] if f.get("proof_outcome") == "confirmed"}


def cell(result: dict[str, Any], endpoint: str, role: str = "other_user") -> str | None:
    from services.access_matrix import build_cells

    return build_cells(result["observations"]).get(endpoint, {}).get(role)
