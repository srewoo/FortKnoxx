"""Retest route: repo scoping, production approval gate, validation (task 4.8)."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import retest as retest_routes
from services.approvals import build_approval
from tests.api_testing.test_retest import App, _confirm, forge_proof, read_proof, seed_db, store


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    app = App("bola_read", "mass_assignment")
    monkeypatch.setattr(retest_routes, "repo_client_factory",
                        lambda _repo: httpx.AsyncClient(transport=httpx.MockTransport(app)))
    from engines.api_testing.credential_store import FernetCipher

    db = asyncio.run(seed_db(FernetCipher()))
    db.repositories.docs.append({"id": "repo-2", "target_url": "https://other.test"})
    api = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(retest_routes.router)
    api.include_router(router)
    api.dependency_overrides[deps.get_db] = lambda: db
    return TestClient(api), db, app


def test_should_close_fixed_finding_through_the_route(env):
    client, db, app = env
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    app.flaws.discard("bola_read")
    resp = client.post("/api/repositories/repo-1/retest", json={"finding_ids": ["f1"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["results"][0]["outcome"] == "fixed" and resp.json()["summary"] == {"fixed": 1}
    assert db.vulnerabilities.docs[0]["triage_status"] == "resolved"


def test_should_scope_retest_to_the_repository(env):
    client, db, app = env
    store(db, asyncio.run(_confirm(app, read_proof)), "f1")
    app.flaws.discard("bola_read")
    resp = client.post("/api/repositories/repo-2/retest", json={"finding_ids": ["f1"]})
    assert resp.status_code == 200 and resp.json()["results"][0]["outcome"] == "not_found"
    assert db.vulnerabilities.docs[0]["triage_status"] == "open" and "retest_runs" not in db.vulnerabilities.docs[0]
    assert client.post("/api/repositories/nope/retest", json={}).status_code == 404


def test_should_return_403_for_production_write_retest_without_approval(env):
    client, db, app = env
    db.repositories.docs[0]["target_environment"] = "production"
    store(db, asyncio.run(_confirm(app, forge_proof)), "w1")
    resp = client.post("/api/repositories/repo-1/retest", json={"finding_ids": ["w1"]})
    assert resp.status_code == 403
    approval = build_approval(repo_id="repo-1", environment="production", actions=["verify"],
                              reason="retest after fix", ttl_hours=1, approver="tok")
    db.approvals.docs.append(approval)
    ok = client.post("/api/repositories/repo-1/retest", json={"finding_ids": ["w1"],
                                                              "authorization_id": approval["id"]})
    assert ok.status_code == 200 and ok.json()["results"][0]["outcome"] == "still_vulnerable"


def test_should_reject_unknown_body_fields_and_missing_key(env, monkeypatch):
    client, _, _ = env
    assert client.post("/api/repositories/repo-1/retest", json={"bogus": 1}).status_code == 422
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY")
    assert client.post("/api/repositories/repo-1/retest", json={}).status_code == 503


def test_should_not_replay_write_proofs_against_a_public_host_without_proof_of_control(env):
    client, db, app = env
    store(db, asyncio.run(_confirm(app, forge_proof)), "w1")
    del db.repositories.docs[0]["target_verification"]
    sent = len(app.requests) if hasattr(app, "requests") else None

    resp = client.post("/api/repositories/repo-1/retest", json={"finding_ids": ["w1"]})

    assert resp.status_code == 403 and "/.well-known/fortknoxx-verification.txt" in resp.json()["detail"]
    assert "retest_runs" not in db.vulnerabilities.docs[0]
    assert sent is None or len(app.requests) == sent


def test_should_open_private_addresses_for_a_retest_only_by_the_repositorys_flag():
    client = retest_routes.repo_client_factory({"target_url": "http://10.0.0.5", "allow_private_dast": True})

    assert client._transport.policy.allow_private is True
