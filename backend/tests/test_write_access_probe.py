"""Write-side access-control probe: cross-user PUT/DELETE, forged owner, cleanup."""

from __future__ import annotations

import base64
import json
import socket

import httpx
import pytest

from engines.specialized.write_access_probe import WriteAccessProbe, collections_from_templates


def _jwt(uid: int) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256'})}.{enc({'data': {'id': uid}})}.s"


A, B = _jwt(10), _jwt(20)


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


def test_collections_from_templates_requires_item_form():
    tpls = ["/api/Feedbacks", "/api/Feedbacks/{id}", "/api/Products", "/rest/basket/{id}"]
    assert collections_from_templates(tpls) == ["/api/Feedbacks"]


def _store_app(*, enforce: bool):
    store: dict[str, dict] = {}
    counter = {"n": 0}

    def who(request):
        a = request.headers.get("Authorization", "")
        return 10 if A in a else 20 if B in a else None

    def handler(request: httpx.Request) -> httpx.Response:
        me = who(request)
        path = request.url.path
        if path == "/api/Feedbacks" and request.method == "GET":
            return httpx.Response(200, json={"data": list(store.values())})
        if path == "/api/Feedbacks" and request.method == "POST":
            body = json.loads(request.content or b"{}")
            counter["n"] += 1
            rid = str(counter["n"])
            owner = body.get("UserId", me)
            store[rid] = {"id": int(rid), "UserId": owner, "comment": body.get("comment")}
            return httpx.Response(201, json={"data": store[rid]})
        if path.startswith("/api/Feedbacks/"):
            rid = path.rsplit("/", 1)[1]
            rec = store.get(rid)
            if not rec:
                return httpx.Response(404)
            if request.method in ("PUT", "DELETE") and enforce and rec["UserId"] != me:
                return httpx.Response(403)
            if request.method == "DELETE":
                store.pop(rid, None)
                return httpx.Response(200, json={"status": "success"})
            if request.method == "PUT":
                return httpx.Response(200, json={"data": rec})
            if request.method == "GET":
                return httpx.Response(200, json={"data": rec})
        return httpx.Response(200, text="home")
    return handler


@pytest.mark.asyncio
async def test_should_flag_cross_user_write_and_forged_owner_when_unenforced():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_store_app(enforce=False))) as client:
        findings = await WriteAccessProbe().probe(
            "https://app.example.com", collections=["/api/Feedbacks"],
            primary_auth={"bearer_token": A}, secondary_auth={"bearer_token": B}, http_client=client)
    kinds = {f["type"] for f in findings}
    assert any("cross-user write" in k for k in kinds)
    assert any("cross-user delete" in k for k in kinds)
    assert any("forged owner" in k for k in kinds)


@pytest.mark.asyncio
async def test_should_not_flag_when_ownership_is_enforced():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_store_app(enforce=True))) as client:
        findings = await WriteAccessProbe().probe(
            "https://app.example.com", collections=["/api/Feedbacks"],
            primary_auth={"bearer_token": A}, secondary_auth={"bearer_token": B}, http_client=client)
    # enforce=True still lets forged-owner POST through (no mass-assignment guard
    # in this stub), but the cross-user PUT/DELETE must be rejected.
    assert not any("cross-user" in f["type"] for f in findings)
