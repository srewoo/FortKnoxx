"""MultiRoleProber: SPA catch-all suppression, ownership-based IDOR, endpoint harvest."""

from __future__ import annotations

import base64
import json
import socket

import httpx
import pytest

from engines.specialized.endpoint_harvest import extract_templates
from engines.specialized.multi_role_probe import MultiRoleProber, identity_of

INDEX = "<html><app-root></app-root><script src='main.js'></script></html>"


def _jwt(user_id: int) -> str:
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256'})}.{enc({'data': {'id': user_id, 'email': f'u{user_id}@x'}})}.sig"


ALICE, BOB = _jwt(22), _jwt(23)
BASKETS = {"1": 1, "22": 22, "23": 23}  # basket id -> owner


def _app(idor: bool):
    def handler(request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("Authorization", "")
        me = 22 if ALICE in auth else 23 if BOB in auth else None
        if path.startswith("/rest/basket/"):
            bid = path.rsplit("/", 1)[1]
            if me is None:
                return httpx.Response(401, text="No Authorization header was found")
            if bid not in BASKETS or (not idor and BASKETS[bid] != me):
                return httpx.Response(403)
            return httpx.Response(200, json={"status": "success", "data": {"id": int(bid), "UserId": BASKETS[bid]}})
        if path.startswith("/api/Products"):
            return httpx.Response(200, json={"data": {"id": 1, "name": "Apple Juice"}})
        return httpx.Response(200, text=INDEX)  # SPA catch-all
    return handler


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


async def _probe(idor: bool, **kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(_app(idor))) as client:
        return await MultiRoleProber().probe(
            "https://shop.example.com", primary_auth={"bearer_token": ALICE},
            secondary_auth={"bearer_token": BOB}, http_client=client, **kw)


def test_identity_reads_nested_jwt_id_claim():
    assert identity_of({"bearer_token": ALICE}) == "22"
    assert identity_of({"bearer_token": "opaque"}) is None
    assert identity_of({"bearer_token": "opaque", "user_id": 7}) == "7"


@pytest.mark.asyncio
async def test_should_report_idor_when_user_reads_object_owned_by_another_user():
    findings = await _probe(True, paths=[], templates=["/rest/basket/{id}"])
    assert [f["category"] for f in findings] == ["cross-tenant-idor"]
    assert "owned by user" in findings[0]["description"]


@pytest.mark.asyncio
async def test_should_not_report_when_ownership_is_enforced():
    assert await _probe(False, paths=[], templates=["/rest/basket/{id}"]) == []


@pytest.mark.asyncio
async def test_should_not_report_public_resources_or_spa_catch_all():
    findings = await _probe(True, paths=["/graphql", "/profile"], templates=["/api/Products/{id}", "/rest/nothing"])
    assert findings == []


def test_extract_templates_from_bundle_strings_and_template_literals():
    js = 'a="/api/Cards";b=`/rest/basket/${e}/checkout`;c=`/rest/basket/${e}`;d="/rest/user/logout";e="/img/x.png"'
    templates = extract_templates(js)
    assert {"/api/Cards", "/api/Cards/{id}", "/rest/basket/{id}"} <= templates
    assert not any("logout" in t or "checkout" in t for t in templates)


@pytest.mark.asyncio
async def test_should_reach_late_templates_when_many_public_endpoints_come_first():
    public = [f"/api/Products{i}/{{id}}" for i in range(80)]
    findings = await _probe(True, paths=[], templates=public + ["/rest/basket/{id}"])
    assert [f["file_path"].rsplit("/", 2)[-2] for f in findings] == ["basket"]


def test_extract_templates_after_host_prefix_in_template_literal():
    js = 'get(`${this.hostServer}/rest/basket/${e}`);put(this.host+"/api/Users")'
    assert "/rest/basket/{id}" in extract_templates(js)
