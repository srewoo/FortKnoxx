"""Identity routes: secrets never returned, host scoping, repo scoping (task 2.1)."""

from __future__ import annotations

import json

import pytest
from cryptography.fernet import Fernet
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import identities as identity_routes
from tests.api.memdb import MemDB

RECIPE = {"kind": "json_login", "login_url": "https://shop.example.com/rest/user/login",
          "username": "alice@x.io", "password": "S3cret-pw!", "token_path": "authentication.token"}


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    db = MemDB()
    db.repositories.docs.append({"id": "repo-1", "target_url": "https://shop.example.com"})
    db.repositories.docs.append({"id": "repo-2", "target_url": "https://other.example.com"})
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(identity_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    return TestClient(app), db


def test_should_store_encrypted_and_never_return_secrets(env):
    client, db = env
    resp = client.post("/api/repositories/repo-1/identities", json={"name": "alice", "recipe": RECIPE})
    assert resp.status_code == 201, resp.text
    assert "S3cret-pw!" not in resp.text and resp.json()["recipe"]["password"] == "<set>"
    stored = json.dumps(db.api_identities.docs)
    assert "S3cret-pw!" not in stored and "fernet:v1:" in stored
    listed = client.get("/api/repositories/repo-1/identities")
    assert "S3cret-pw!" not in listed.text and len(listed.json()) == 1


def test_should_reject_login_url_off_the_registered_host(env):
    client, _ = env
    bad = {**RECIPE, "login_url": "http://169.254.169.254/latest/meta-data"}
    resp = client.post("/api/repositories/repo-1/identities", json={"name": "x", "recipe": bad})
    assert resp.status_code == 422


def test_should_reject_invalid_recipe_without_echoing_secret(env):
    client, _ = env
    resp = client.post("/api/repositories/repo-1/identities",
                       json={"name": "x", "recipe": {**RECIPE, "unexpected": "S3cret-pw!"}})
    assert resp.status_code == 422 and "S3cret-pw!" not in resp.text


def test_should_scope_identities_to_their_repository(env):
    client, _ = env
    ident = client.post("/api/repositories/repo-1/identities", json={"name": "alice", "recipe": RECIPE}).json()
    assert client.get("/api/repositories/repo-2/identities").json() == []
    assert client.delete(f"/api/repositories/repo-2/identities/{ident['id']}").status_code == 404
    assert client.post(f"/api/repositories/repo-2/identities/{ident['id']}/test").status_code == 404
    assert client.delete(f"/api/repositories/repo-1/identities/{ident['id']}").status_code == 204


def test_should_return_503_without_master_key(env, monkeypatch):
    client, _ = env
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY")
    resp = client.post("/api/repositories/repo-1/identities", json={"name": "alice", "recipe": RECIPE})
    assert resp.status_code == 503


def test_should_404_for_unknown_repository(env):
    client, _ = env
    assert client.get("/api/repositories/nope/identities").status_code == 404


def test_should_not_take_the_clone_url_for_the_target(env):
    client, db = env
    db.repositories.docs.append({"id": "repo-3", "url": "https://github.com/org/app.git"})
    recipe = {**RECIPE, "login_url": "https://github.com/session"}

    resp = client.post("/api/repositories/repo-3/identities", json={"name": "x", "recipe": recipe})

    assert resp.status_code == 422 and db.api_identities.docs == []


def test_should_keep_a_declared_role_and_tenant_and_let_them_be_changed(env):
    client, db = env
    made = client.post("/api/repositories/repo-1/identities",
                       json={"name": "sam", "role": "support", "app_tenant": "acme", "recipe": RECIPE})  # fmt: skip
    assert made.status_code == 201, made.text
    assert (made.json()["role"], made.json()["app_tenant"]) == ("support", "acme")
    changed = client.patch(f"/api/repositories/repo-1/identities/{made.json()['id']}",
                           json={"role": "user", "app_tenant": None})  # fmt: skip
    assert changed.status_code == 200, changed.text
    assert (changed.json()["role"], changed.json()["app_tenant"]) == ("user", None)
    assert "S3cret-pw!" not in changed.text
    # FortKnoxx's own tenant field is a different thing and is never written by this route.
    assert "tenant_id" not in db.api_identities.docs[0]


def test_should_refuse_a_role_name_the_declaration_could_not_hold(env):
    client, _ = env
    for role in ("Not A Role", "anonymous", ""):
        resp = client.post("/api/repositories/repo-1/identities",
                           json={"name": "x", "role": role, "recipe": RECIPE})  # fmt: skip
        assert resp.status_code == 422, role


def test_should_not_change_an_identity_of_another_repository(env):
    client, _ = env
    made = client.post("/api/repositories/repo-1/identities", json={"name": "alice", "recipe": RECIPE}).json()
    resp = client.patch(f"/api/repositories/repo-2/identities/{made['id']}", json={"role": "admin"})
    assert resp.status_code == 404
