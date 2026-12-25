"""A tiny stateful REST app for proof-protocol tests (httpx.MockTransport handler).

Users: token ``tA`` → id ``1``, token ``tB`` → id ``2``. Collection
``/api/Notes`` with items ``/api/Notes/{id}`` owned via ``UserId``. Each
``flaws`` entry switches one authorisation check off. Each user is listed their
own notes, which is what shows a note is private to its owner.
"""

from __future__ import annotations

import json
import re

import httpx

USERS = {"Bearer tA": "1", "Bearer tB": "2"}


class FakeApp:
    def __init__(self, *flaws: str, error_200: bool = False, spa: bool = False) -> None:
        self.flaws, self.error_200, self.spa = set(flaws), error_200, spa
        self.notes: dict[str, dict] = {}
        self.next_id = 1
        self.requests: list[httpx.Request] = []

    def _deny(self, code: int) -> httpx.Response:
        if self.error_200:  # some APIs answer 200 with an error envelope
            return httpx.Response(200, json={"error": "forbidden"})
        return httpx.Response(code, json={"error": "denied"})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        user = USERS.get(request.headers.get("Authorization", ""))
        path = request.url.path
        item = re.fullmatch(r"/api/Notes/(\w+)", path)
        if path == "/api/Notes" and request.method == "POST":
            if not user and "unauth" not in self.flaws:
                return self._deny(401)
            body = json.loads(request.content or b"{}")
            owner = str(body.get("UserId")) if "mass_assignment" in self.flaws and body.get("UserId") else user
            nid = str(self.next_id)
            self.next_id += 1
            # A safe app stores only fields it owns; a client "role" is never persisted
            # unless "privilege_mass_assignment" is in the flaws.
            stored = {k: body[k] for k in ("comment", "title", "text") if k in body}
            if "privilege_mass_assignment" in self.flaws and body.get("role"):
                stored["role"] = body["role"]
            self.notes[nid] = {**stored, "id": nid, "UserId": owner, "role": stored.get("role", "user")}
            return httpx.Response(201, json={"data": self.notes[nid]})
        if path == "/api/Notes" and request.method == "GET" and user:
            return httpx.Response(200, json=[n for n in self.notes.values() if n["UserId"] == user])
        if item:
            return self._item(request, user, item.group(1))
        if self.spa:
            return httpx.Response(200, text="<html>app</html>")
        return httpx.Response(404, json={"error": "not found"})

    def _item(self, request: httpx.Request, user: str | None, nid: str) -> httpx.Response:
        note = self.notes.get(nid)
        if note is None:
            return httpx.Response(404, json={"error": "not found"})
        if not user and "unauth" not in self.flaws:
            return self._deny(401)
        owns = note["UserId"] == user or (user is None and "unauth" in self.flaws)
        if request.method == "GET":
            return httpx.Response(200, json={"data": note}) if owns or "bola_read" in self.flaws else self._deny(403)
        if request.method == "PUT":
            if not owns and "bola_write" not in self.flaws:
                return self._deny(403)
            if "fake_write" in self.flaws and not owns:
                return httpx.Response(200, json={"data": note})  # claims success, changes nothing
            note.update({k: v for k, v in json.loads(request.content).items() if k not in ("id", "UserId")})
            return httpx.Response(200, json={"data": note})
        if request.method == "DELETE":
            if not owns and "bola_delete" not in self.flaws:
                return self._deny(403)
            del self.notes[nid]
            return httpx.Response(204)
        return httpx.Response(405)
