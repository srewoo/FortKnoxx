"""Asset DTO served to MCP agents must never carry repository credentials."""

from __future__ import annotations

from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import assets as asset_routes
from tests.api.memdb import MemDB


def _client(db):
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(asset_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    return TestClient(app)


def test_should_strip_tokens_and_url_credentials_from_assets():
    db = MemDB()
    db.repositories.docs.append(
        {
            "id": "r1",
            "name": "svc",
            "access_token": "ghp_secret",
            "url": "https://oauth2:ghp_inline@gitlab.example.com/g/svc.git?x=1",
        }
    )
    body = _client(db).get("/api/assets").json()
    assert "ghp_secret" not in str(body) and "ghp_inline" not in str(body)
    assert body["data"][0]["repository_url"] == "https://gitlab.example.com/g/svc.git"
    assert body["data"][0]["type"] == "repository"


def test_should_return_history_with_canonical_status_and_404_unknown_asset():
    db = MemDB()
    db.repositories.docs.append({"id": "r1", "name": "svc", "target_url": "https://staging.example.com"})
    db.scans.docs.append({"id": "s1", "repo_id": "r1", "status": "scanning", "started_at": "2026-12-01"})
    client = _client(db)
    assert client.get("/api/assets/r1").json()["type"] == "application"
    assert client.get("/api/assets/r1/history").json()["data"][0]["status"] == "running"
    assert client.get("/api/assets/nope").status_code == 404
