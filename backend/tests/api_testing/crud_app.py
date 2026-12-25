"""A configurable CRUD API for the write-path tests (httpx.MockTransport handler).

Users: token ``tA`` → ``u1``, ``tB`` → ``u2``. One collection, ``/api/Notes``.
Options change the parts applications really differ in: what a create answers
with, which methods update, which checks are missing, and which request stalls.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import httpx

USERS = {"Bearer tA": "u1", "Bearer tB": "u2"}
A = {"bearer_token": "tA", "user_id": "u1"}
B = {"bearer_token": "tB", "user_id": "u2"}
BASE = "https://app.test"
COLLECTION = "/api/Notes"
_STORED = ("comment", "title", "text", "name")


def routes(*updates: str) -> list[tuple[str, str]]:
    item = COLLECTION + "/{id}"
    return [
        ("GET", COLLECTION),
        ("GET", item),
        ("POST", COLLECTION),
        ("DELETE", item),
        *((m, item) for m in (updates or ("PUT",))),
    ]


class CrudApp:
    """``answer``: how a create names the new object: id, _id, uuid, oid, nested, location,
    listing (the answer says only "created"), or hidden (and there is no listing either)."""

    def __init__(
        self,
        *flaws: str,
        answer: str = "id",
        updates: tuple[str, ...] = ("PUT",),
        stall: Callable[[httpx.Request], bool] | None = None,
        first_id: str | None = None,
    ) -> None:
        self.flaws, self.answer, self.updates, self.stall = set(flaws), answer, updates, stall
        self.first_id = first_id
        self.notes: dict[str, dict] = {}
        self.made: list[dict] = []
        self.requests: list[httpx.Request] = []
        self.count = 0

    def sent(self, method: str, path: str | None = None) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == method and path in (None, r.url.path)]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not USERS.get(request.headers.get("Authorization", "")):
            # Every variant refuses visitors: that is what shows the test users are signed in.
            return httpx.Response(401, json={"error": "log in"})
        if self.stall and self.stall(request):
            if request.method == "POST":  # the server did the work; only the answer never arrived
                self._handle(request)
            raise httpx.ReadTimeout("stalled", request=request)
        return self._handle(request)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        user = USERS.get(request.headers.get("Authorization", ""))
        path = request.url.path
        if not user:
            return httpx.Response(401, json={"error": "log in"})
        if path == COLLECTION and request.method == "POST":
            return self._create(user, json.loads(request.content or b"{}"))
        if path == COLLECTION and request.method == "GET":
            if self.answer == "hidden":
                return httpx.Response(405)
            return httpx.Response(200, json=[n for n in self.notes.values() if n["ownerId"] == user])
        item = re.fullmatch(re.escape(COLLECTION) + r"/([^/]+)", path)
        if item:
            return self._item(request, user, item.group(1))
        return httpx.Response(404, json={"error": "not found"})

    def _create(self, user: str, body: dict) -> httpx.Response:
        if "strict" in self.flaws:
            return httpx.Response(422, json={"error": "unknown fields"})
        self.count += 1
        rid = self.first_id if self.first_id and self.count == 1 else f"n{self.count}"
        key = {"_id": "_id", "oid": "_id", "uuid": "uuid"}.get(self.answer, "id")
        stored = {k: v for k, v in body.items() if k in _STORED}
        stored["role"] = body["role"] if "role" in self.flaws and body.get("role") else "user"
        stored["isAdmin"] = bool(body.get("isAdmin")) if "is_admin" in self.flaws else False
        value = {"$oid": rid} if self.answer == "oid" else rid
        note = {**stored, key: value, "ownerId": user}
        self.notes[rid] = note
        self.made.append(dict(note))
        if self.answer == "location":
            return httpx.Response(201, headers={"Location": f"{COLLECTION}/{rid}"})
        if self.answer in ("listing", "hidden"):
            return httpx.Response(201, json={"message": "created"})
        if self.answer == "nested":
            return httpx.Response(201, json={"status": "ok", "data": {"note": note}})
        return httpx.Response(201, json=note)

    def _item(self, request: httpx.Request, user: str, rid: str) -> httpx.Response:
        note = self.notes.get(rid)
        if note is None:
            return httpx.Response(404, json={"error": "not found"})
        owns = note["ownerId"] == user
        if request.method == "GET":
            return httpx.Response(200, json=note) if owns else httpx.Response(403)
        if request.method == "DELETE":
            if "keeps" in self.flaws:
                return httpx.Response(403, json={"error": "cannot delete"})
            if not owns and "bola_delete" not in self.flaws:
                return httpx.Response(403)
            del self.notes[rid]
            return httpx.Response(204)
        if request.method not in self.updates:
            return httpx.Response(405)
        if not owns and f"bola_{request.method.lower()}" not in self.flaws:
            return httpx.Response(403)
        note.update({k: v for k, v in json.loads(request.content).items() if k in _STORED})
        return httpx.Response(200, json=note)
