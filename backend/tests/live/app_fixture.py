"""A small multi-user application with one collection, for running the real access suite in process."""

from __future__ import annotations

import itertools
import json
import re
from typing import Any

import httpx

from tests.api.memdb import MemDB

USERS = {"auth_config": {"bearer_token": "token-a"}, "secondary_auth_config": {"bearer_token": "token-b"}}
_WHO = {"Bearer token-a": "101", "Bearer token-b": "202"}
_ROUTES = [("GET", ""), ("POST", ""), ("GET", "/{id}"), ("PUT", "/{id}"), ("DELETE", "/{id}")]


def with_routes(db: MemDB, collection: str = "/api/posts") -> MemDB:
    db.api_code_routes.docs += [
        {"repo_id": "r1", "method": method, "template": collection + tail} for method, tail in _ROUTES
    ]
    return db


class Posts:
    """Owners read and change their own posts; everyone else is refused."""

    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self._ids = itertools.count(1)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>home</p>")
        user = _WHO.get(request.headers.get("authorization", ""))
        if not request.url.path.startswith("/api/posts"):
            return httpx.Response(404)
        if not user:
            return httpx.Response(401, json={"error": "login required"})
        if request.url.path == "/api/posts":
            if request.method == "POST":
                rid = str(next(self._ids))
                body = json.loads(request.content or b"{}")
                self.objects[rid] = {**body, "id": rid, "authorId": user}
                return httpx.Response(201, json=self.objects[rid])
            return httpx.Response(200, json=[o for o in self.objects.values() if o["authorId"] == user])
        return self._item(request, user)

    def _item(self, request: httpx.Request, user: str) -> httpx.Response:
        found = re.fullmatch(r"/api/posts/([^/]+)", request.url.path)
        post = self.objects.get(found.group(1)) if found else None
        if post is None:
            return httpx.Response(404, json={"error": "not found"})
        if post["authorId"] != user:
            return httpx.Response(403, json={"error": "forbidden"})
        if request.method == "DELETE":
            del self.objects[post["id"]]
            return httpx.Response(204)
        if request.method in ("PUT", "PATCH"):
            post.update(json.loads(request.content or b"{}"))
        return httpx.Response(200, json=post)
