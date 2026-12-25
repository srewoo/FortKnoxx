"""Ingestion routes: uploads, scoping, production refusal (task 4.9)."""

from __future__ import annotations

import io
import json
import socket

import httpx
import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import ingest as ingest_routes
from tests.api.memdb import MemDB

HAR = {"log": {"entries": [
    {"request": {"method": "GET", "url": "https://shop.example.com/api/users/9",
                 "headers": [{"name": "Authorization", "value": "Bearer eyJSECRETBEARER"}]},
     "response": {"status": 200, "content": {"mimeType": "application/json"}}},
    {"request": {"method": "GET", "url": "https://evil.example.org/x", "headers": []}, "response": {"status": 200}}]}}
COLLECTION = {"info": {"name": "c"}, "item": [{"request": {"method": "GET", "url": "https://shop.example.com/api/a/:id"}}]}


def _no_dns(*_args, **_kwargs):
    raise OSError("no DNS in tests")


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "recording_proxy")
    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)
    db = MemDB()
    db.repositories.docs += [
        {"id": "repo-1", "target_url": "https://shop.example.com", "target_environment": "staging"},
        {"id": "repo-prod", "target_url": "https://live.example.com", "target_environment": "production"},
        {"id": "repo-2", "target_url": "https://other.example.com"}]
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(ingest_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    ingest_routes._PROXIES.clear()
    return TestClient(app), db


def _file(obj) -> dict:
    return {"file": ("x.json", io.BytesIO(json.dumps(obj).encode()), "application/json")}


def test_should_import_har_and_report_counts(env):
    client, db = env
    resp = client.post("/api/repositories/repo-1/imports/har", files=_file(HAR))
    assert resp.status_code == 200, resp.text
    assert resp.json()["routes"] == 1 and resp.json()["skipped"] == 1
    assert [d["repo_id"] for d in db.api_imported_routes.docs] == ["repo-1"]
    assert "eyJSECRETBEARER" not in json.dumps(db.api_imported_routes.docs) + resp.text


def test_should_import_postman_collection(env):
    client, db = env
    resp = client.post("/api/repositories/repo-1/imports/postman", files=_file(COLLECTION))
    assert resp.status_code == 200 and resp.json()["source"] == "postman"
    assert db.api_imported_routes.docs[0]["template"] == "/api/a/{id}"


def test_should_scope_imports_to_the_repository_host(env):
    client, db = env
    resp = client.post("/api/repositories/repo-2/imports/har", files=_file(HAR))
    assert resp.status_code == 200 and resp.json()["routes"] == 0 and db.api_imported_routes.docs == []


def test_should_return_404_for_unknown_repo(env):
    client, _ = env
    assert client.post("/api/repositories/nope/imports/har", files=_file(HAR)).status_code == 404
    assert client.post("/api/repositories/nope/proxy/start").status_code == 404


def test_should_reject_invalid_uploads(env):
    client, _ = env
    bad = {"file": ("x.json", io.BytesIO(b"not json"), "application/json")}
    assert client.post("/api/repositories/repo-1/imports/har", files=bad).status_code == 422
    assert client.post("/api/repositories/repo-1/imports/har", files=_file({"a": 1})).status_code == 422
    assert client.post("/api/repositories/repo-1/imports/postman", files=_file({"a": 1})).status_code == 422


def test_should_reject_oversized_upload(env, monkeypatch):
    client, _ = env
    monkeypatch.setattr(ingest_routes, "MAX_UPLOAD_BYTES", 10)
    assert client.post("/api/repositories/repo-1/imports/har", files=_file(HAR)).status_code == 413


def test_should_refuse_proxy_for_production_with_409(env):
    client, _ = env
    assert client.post("/api/repositories/repo-prod/proxy/start").status_code == 409


def test_should_refuse_proxy_for_a_staging_label_on_a_production_server(env):
    client, db = env
    db.repositories.docs[0]["target_url"] = "https://live.example.com"
    assert client.post("/api/repositories/repo-1/proxy/start").status_code == 409


def test_should_start_and_stop_proxy_and_flush_counts(env):
    client, db = env
    started = client.post("/api/repositories/repo-1/proxy/start")
    assert started.status_code == 200 and started.json()["port"] > 0
    assert client.post("/api/repositories/repo-1/proxy/start").status_code == 409
    stopped = client.post("/api/repositories/repo-1/proxy/stop")
    assert stopped.status_code == 200 and stopped.json()["exchanges"] == 0
    assert client.post("/api/repositories/repo-1/proxy/stop").status_code == 404
    assert isinstance(httpx.URL("http://127.0.0.1"), httpx.URL) and db.api_imported_routes.docs == []


def test_should_hide_the_recording_proxy_unless_the_experiment_is_enabled(env, monkeypatch):
    client, _ = env
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    assert client.post("/api/repositories/repo-1/proxy/start").status_code == 404
    assert client.post("/api/repositories/repo-1/proxy/stop").status_code == 404
    assert ingest_routes._PROXIES == {}
