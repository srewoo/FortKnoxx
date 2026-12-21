"""Explicit traffic ingestion (task 4.9): HAR, Postman, Newman, store, recording proxy."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from engines.api_testing.ingest import (
    IngestFormatError,
    ProxyRefused,
    RecordingProxy,
    import_routes,
    imported_templates,
    parse_har,
    parse_postman,
)
from tests.api.memdb import MemDB

SECRET_TOKENS = ["eyJSECRETBEARER", "sessionCookieValue123", "apikey-secret-777", "hunter2-password", "csrf-tok-999"]
HOSTS = {"shop.example.com"}


def _har() -> dict:
    def entry(method, url, status=200, body=None, extra=None):
        req = {"method": method, "url": url, "headers": [
            {"name": "Authorization", "value": "Bearer eyJSECRETBEARER"},
            {"name": "Cookie", "value": "sid=sessionCookieValue123"},
            {"name": "X-API-Key", "value": "apikey-secret-777"},
            {"name": "Accept", "value": "application/json"}, *(extra or [])], "cookies": [{"name": "sid"}]}
        if body:
            req["postData"] = {"text": body}
        return {"request": req, "response": {"status": status, "headers": [
            {"name": "Set-Cookie", "value": "sid=sessionCookieValue123"}],
            "content": {"mimeType": "application/json; charset=utf-8"}}}
    return {"log": {"version": "1.2", "entries": [
        entry("GET", "https://shop.example.com/api/users/42?token=csrf-tok-999&page=2"),
        entry("GET", "https://shop.example.com/api/users/43"),
        entry("POST", "https://shop.example.com/api/login", body='{"email":"a@b.c","password":"hunter2-password"}'),
        entry("GET", "https://tracker.evil.com/pixel/1"),
        entry("GET", "https://shop.example.com/api/orders/3f2b8a9e-1c4d-4e5f-9a6b-7c8d9e0f1a2b", status=404)]}}


def test_should_import_har_keeping_only_allowlisted_hosts_and_templatizing():
    out = parse_har(_har(), HOSTS)
    assert len(out) == 4 and all(e.host == "shop.example.com" for e in out)
    assert {e.template for e in out} == {"/api/users/{id}", "/api/login", "/api/orders/{id}"}
    first = out[0]
    assert first.status == 200 and first.response_content_type == "application/json"
    assert first.auth_header_names == ("Authorization", "Cookie", "X-API-Key")
    assert first.request_headers["Authorization"] == "<masked>" and first.request_headers["Accept"] == "application/json"
    assert "Set-Cookie" not in first.request_headers


def test_should_never_keep_credential_values_from_har():
    blob = json.dumps([e.__dict__ for e in parse_har(_har(), HOSTS)])
    for secret in SECRET_TOKENS:
        assert secret not in blob
    login = next(e for e in parse_har(_har(), HOSTS) if e.template == "/api/login")
    assert login.request_body == {"email": "a@b.c", "password": "<masked>"}


def test_should_reject_non_har_documents():
    with pytest.raises(IngestFormatError):
        parse_har({"foo": 1}, HOSTS)


def test_should_bound_large_bodies():
    har = {"log": {"entries": [{"request": {"method": "POST", "url": "https://shop.example.com/x",
                                            "headers": [], "postData": {"text": "a" * 200_000}},
                                "response": {"status": 200}}]}}
    assert parse_har(har, HOSTS)[0].request_body == {"_truncated": True}


COLLECTION = {
    "info": {"name": "shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "variable": [{"key": "baseUrl", "value": "https://shop.example.com"}, {"key": "tok", "value": "eyJSECRETBEARER"}],
    "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{tok}}"}]},
    "item": [
        {"name": "users", "item": [
            {"name": "get", "request": {"method": "GET", "header": [{"key": "Accept", "value": "application/json"}],
                                        "url": {"raw": "{{baseUrl}}/api/users/:userId?api_key=apikey-secret-777",
                                                "variable": [{"key": "userId", "value": "7"}]}},
             "response": [{"code": 200, "header": [{"key": "Content-Type", "value": "application/json"}]}]},
            {"name": "obj-url", "request": {"method": "PUT", "url": {
                "protocol": "https", "host": ["shop", "example", "com"], "path": ["api", "users", "15"]},
                "body": {"mode": "raw", "raw": "{\"name\":\"x\",\"token\":\"hunter2-password\"}"}}}]},
        {"name": "key", "request": {"method": "GET", "url": "{{baseUrl}}/api/items/{{itemId}}",
                                    "auth": {"type": "apikey", "apikey": [
                                        {"key": "key", "value": "X-Shop-Key"}, {"key": "value", "value": "apikey-secret-777"}]}}},
        {"name": "off", "request": {"method": "GET", "url": "https://other.example.org/api/x"}},
        {"name": "unresolved", "request": {"method": "GET", "url": "{{missing}}/api/y"}}]}


def test_should_import_postman_with_folders_variables_and_path_params():
    out, source = parse_postman(COLLECTION, HOSTS)
    assert source == "postman"
    assert {(e.method, e.template) for e in out} == {
        ("GET", "/api/users/{userId}"), ("PUT", "/api/users/{id}"), ("GET", "/api/items/{itemId}")}
    get = next(e for e in out if e.method == "GET" and "users" in e.template)
    assert get.status == 200 and "Authorization" in get.auth_header_names  # inherited collection auth
    assert "api_key=%3Cmasked%3E" in get.url
    assert next(e for e in out if "items" in e.template).auth_header_names == ("X-Shop-Key",)


def test_should_never_keep_credential_values_from_postman():
    out, _ = parse_postman(COLLECTION, HOSTS)
    blob = json.dumps([e.__dict__ for e in out])
    for secret in SECRET_TOKENS:
        assert secret not in blob


def test_should_substitute_environment_variables():
    doc = {"info": {"name": "c"}, "item": [{"request": {"method": "GET", "url": "{{host}}/api/a"}}]}
    env = {"values": [{"key": "host", "value": "https://shop.example.com", "enabled": True}]}
    out, _ = parse_postman(doc, HOSTS, env)
    assert [e.template for e in out] == ["/api/a"]


def test_should_parse_newman_report():
    report = {"collection": {"variable": []}, "run": {"executions": [
        {"request": {"method": "POST", "url": {"protocol": "https", "host": ["shop", "example", "com"],
                                               "path": ["api", "carts", "123"], "query": []},
                     "header": [{"key": "Authorization", "value": "Bearer eyJSECRETBEARER"}],
                     "body": {"mode": "raw", "raw": "{\"qty\":1}"}},
         "response": {"code": 201, "header": [{"key": "Content-Type", "value": "application/json"}]}},
        {"request": {"method": "GET", "url": {"protocol": "https", "host": ["evil", "io"], "path": ["z"]}},
         "response": {"code": 200}}]}}
    out, source = parse_postman(report, HOSTS)
    assert source == "newman" and len(out) == 1
    assert (out[0].method, out[0].template, out[0].status) == ("POST", "/api/carts/{id}", 201)
    assert "eyJSECRETBEARER" not in json.dumps(out[0].__dict__)


def test_should_reject_unknown_postman_document():
    with pytest.raises(IngestFormatError):
        parse_postman({"hello": "world"}, HOSTS)


def test_should_upsert_routes_and_never_store_secrets():
    db = MemDB()

    async def go():
        await import_routes(db, "r1", parse_har(_har(), HOSTS), "har")
        res = await import_routes(db, "r1", parse_har(_har(), HOSTS), "har")
        await import_routes(db, "r2", parse_har(_har(), HOSTS), "har")
        return res, await imported_templates(db, "r1")

    res, templates = asyncio.run(go())
    assert res["routes"] == 3 and res["auth_headers"] == ["Authorization", "Cookie", "X-API-Key"]
    assert templates == [("GET", "/api/orders/{id}"), ("GET", "/api/users/{id}"), ("POST", "/api/login")]
    r1 = [d for d in db.api_imported_routes.docs if d["repo_id"] == "r1"]
    assert len(r1) == 3 and next(d for d in r1 if d["template"] == "/api/users/{id}")["count"] == 4
    stored = json.dumps(db.api_imported_routes.docs)
    for secret in SECRET_TOKENS:
        assert secret not in stored


def test_should_reject_unknown_source():
    with pytest.raises(ValueError):
        asyncio.run(import_routes(MemDB(), "r", [], "bogus"))


# ---- recording proxy -------------------------------------------------------

REPO = {"id": "r1", "target_url": "https://shop.example.com", "target_environment": "staging"}
RESOLVER = lambda host, port: ["93.184.216.34"]  # noqa: E731


def _upstream(seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=fromUpstream"})
    return httpx.MockTransport(handler)


async def _via_proxy(proxy: RecordingProxy, method: str, path: str, **kw) -> httpx.Response:
    async with httpx.AsyncClient(trust_env=False) as client:
        return await client.request(method, f"http://127.0.0.1:{proxy.port}{path}", **kw)


def test_should_record_and_flush_proxied_exchanges_masked():
    db, seen = MemDB(), []

    async def go():
        proxy = RecordingProxy(REPO, db, inner=_upstream(seen), resolver=RESOLVER)
        await proxy.start()
        resp = await _via_proxy(proxy, "GET", "/api/users/42?page=1", headers={
            "Authorization": "Bearer eyJSECRETBEARER", "Cookie": "sid=sessionCookieValue123"})
        post = await _via_proxy(proxy, "POST", "/api/login", json={"user": "a", "password": "hunter2-password"})
        return resp, post, await proxy.stop(), proxy

    resp, post, stats, proxy = asyncio.run(go())
    assert resp.status_code == 200 and resp.json() == {"ok": True} and post.status_code == 200
    assert seen[0].url.path == "/api/users/42" and seen[0].headers["Authorization"] == "Bearer eyJSECRETBEARER"
    assert stats["exchanges"] == 2 and stats["routes"] == 2
    assert {(d["method"], d["template"], d["source"]) for d in db.api_imported_routes.docs} == {
        ("GET", "/api/users/{id}", "proxy"), ("POST", "/api/login", "proxy")}
    blob = json.dumps(db.api_imported_routes.docs) + json.dumps([e.__dict__ for e in proxy.exchanges])
    for secret in SECRET_TOKENS:
        assert secret not in blob


def test_should_refuse_production_targets():
    with pytest.raises(ProxyRefused):
        RecordingProxy({**REPO, "target_environment": "production"}, MemDB())


def test_should_reject_forward_proxy_chunked_and_oversized_requests():
    db, seen = MemDB(), []

    async def raw(port: int, payload: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(payload)
        await writer.drain()
        data = await reader.read(4096)
        writer.close()
        return data

    async def go():
        proxy = RecordingProxy(REPO, db, inner=_upstream(seen), resolver=RESOLVER, max_request_body=10)
        await proxy.start()
        absolute = await raw(proxy.port, b"GET http://169.254.169.254/ HTTP/1.1\r\nHost: x\r\n\r\n")
        chunked = await raw(proxy.port, b"POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        big = await raw(proxy.port, b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 999\r\n\r\n")
        connect = await raw(proxy.port, b"CONNECT evil.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        await proxy.stop()
        return absolute, chunked, big, connect

    absolute, chunked, big, connect = asyncio.run(go())
    assert absolute.startswith(b"HTTP/1.1 400") and chunked.startswith(b"HTTP/1.1 411")
    assert big.startswith(b"HTTP/1.1 413") and connect.startswith(b"HTTP/1.1 405")
    assert seen == []


def test_should_cap_recorded_exchanges():
    db = MemDB()

    async def go():
        proxy = RecordingProxy(REPO, db, inner=_upstream([]), resolver=RESOLVER, max_exchanges=1)
        await proxy.start()
        for path in ("/a", "/b", "/c"):
            await _via_proxy(proxy, "GET", path)
        return await proxy.stop()

    stats = asyncio.run(go())
    assert stats["exchanges"] == 1 and stats["dropped"] == 2


def test_should_block_upstream_hosts_off_the_allowlist():
    """A target whose DNS later resolves to a private address is refused, not proxied."""
    db, seen = MemDB(), []

    async def go():
        proxy = RecordingProxy(REPO, db, inner=_upstream(seen), resolver=lambda h, p: ["10.0.0.5"])
        await proxy.start()
        resp = await _via_proxy(proxy, "GET", "/api/x")
        await proxy.stop()
        return resp

    assert asyncio.run(go()).status_code == 502 and seen == []


def test_should_stop_listening_after_idle_timeout():
    async def go():
        proxy = RecordingProxy(REPO, MemDB(), inner=_upstream([]), resolver=RESOLVER, idle_timeout_s=0.2)
        await proxy.start()
        await asyncio.sleep(0.6)
        expired, running = proxy.idle_expired, proxy.running
        await proxy.stop()
        return expired, running

    assert asyncio.run(go()) == (True, False)
