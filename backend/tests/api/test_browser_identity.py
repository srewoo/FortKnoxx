"""Saving and testing a browser-login test user, and logging it in once per scan."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import identities as identity_routes
from engines.api_testing.credential_store import FernetCipher
from engines.api_testing.identities import identity_from_auth_config
from engines.api_testing.identity_store import create_identity
from secrets_vault.encryption import EncryptionService
from services import browser_identity, live_identities
from tests.api.memdb import MemDB
from tests.browser.kit import ENV, OK, Broker, app_api, guarded, writes

BASE = "http://app.test"
RECIPE = {"kind": "browser_login", "login_url": f"{BASE}/login", "username": "alice@example.test",
          "password": "correct horse 42!", "check_url": f"{BASE}/api/me"}  # fmt: skip


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_login")
    for module in (identity_routes, live_identities):
        monkeypatch.setattr(module, "build_client", lambda policy: guarded(app_api))
    browser_identity.recent.clear()
    db = MemDB()
    db.repositories.docs.append({"id": "repo-1", "target_url": BASE, "allow_private_dast": True,
                                 "target_environment": "staging"})  # fmt: skip
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(identity_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db

    def broker(result=OK):
        made = Broker(tmp_path, writes(result))
        monkeypatch.setattr(ENV, lambda: made)
        return made

    return TestClient(app), db, broker


def save(client, name="alice"):
    return client.post("/api/repositories/repo-1/identities", json={"name": name, "recipe": RECIPE})


def test_it_cannot_be_saved_while_the_feature_is_off(env, monkeypatch):
    client, db, _ = env
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    response = save(client)
    assert response.status_code == 422 and "FORTKNOXX_EXPERIMENTAL=browser_login" in response.text
    assert db.api_identities.docs == []


def test_a_test_reports_a_verified_login_and_records_it(env):
    client, db, broker = env
    broker()
    identity = save(client).json()
    answer = client.post(f"/api/repositories/repo-1/identities/{identity['id']}/test").json()
    assert (answer["ok"], answer["login_state"], answer["outcome"]) == (True, "verified", "ok")
    assert "tok-1" not in str(answer)
    assert db.api_identities.docs[0]["last_login"]["outcome"] == "ok"


def test_a_failed_test_says_which_step_and_what_the_page_showed(env):
    client, db, broker = env
    broker({"version": 1, "outcome": "bad_step", "step_index": 1, "action": "click",
            "final_url": f"{BASE}/login", "inputs": [{"type": "text", "name": "u"}]})  # fmt: skip
    identity = save(client).json()
    answer = client.post(f"/api/repositories/repo-1/identities/{identity['id']}/test").json()
    assert (answer["ok"], answer["outcome"], answer["step_index"]) == (False, "bad_step", 1)
    assert answer["inputs"][0]["name"] == "u" and "step 2" in answer["reason"]
    assert db.api_identities.docs[0]["last_login"] == {
        "at": db.api_identities.docs[0]["last_login"]["at"], "outcome": "bad_step", "step_index": 1}  # fmt: skip


def test_on_production_nothing_is_sent_without_an_approval(env):
    client, db, broker = env
    made = broker()
    db.repositories.docs[0]["target_environment"] = "production"
    identity = save(client).json()
    response = client.post(f"/api/repositories/repo-1/identities/{identity['id']}/test")
    assert response.status_code == 403 and made.jobs == []


def test_testing_is_limited_so_an_account_is_not_locked(env):
    client, _, broker = env
    broker()
    identity = save(client).json()
    codes = [
        client.post(f"/api/repositories/repo-1/identities/{identity['id']}/test").status_code
        for _ in range(6)
    ]
    assert codes == [200] * 5 + [429]


async def _two_users(db):
    cipher = FernetCipher(EncryptionService(EncryptionService.generate_key()))
    for name in ("ann", "bob"):
        await create_identity(
            db, "repo-1", name=name, role="user", user_id=name, recipe=RECIPE, cipher=cipher
        )
    return cipher


@pytest.mark.asyncio
async def test_a_scan_logs_each_browser_user_in_once(env, monkeypatch):
    _, db, broker = env
    made = broker()
    cipher = await _two_users(db)
    monkeypatch.setattr(live_identities, "FernetCipher", lambda: cipher)
    configs = await live_identities.log_in(db, db.repositories.docs[0], BASE)
    again = identity_from_auth_config("primary", configs["primary"])
    assert again.login.material.headers == {"authorization": "Bearer tok-1"}
    assert len(made.jobs) == 2


@pytest.mark.asyncio
async def test_a_queued_scan_leaves_the_browser_login_to_the_worker(env, monkeypatch):
    _, db, broker = env
    made = broker()
    cipher = await _two_users(db)
    monkeypatch.setattr(live_identities, "FernetCipher", lambda: cipher)
    configs = await live_identities.log_in(db, db.repositories.docs[0], BASE, later=True)
    assert sorted(configs) == ["primary", "secondary"] and made.jobs == []
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    with pytest.raises(live_identities.LiveIdentityError, match="off"):
        await live_identities.log_in(db, db.repositories.docs[0], BASE, later=True)
