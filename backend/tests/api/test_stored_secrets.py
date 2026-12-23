"""Tokens outside the settings service are stored encrypted, old ones included."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import BackgroundTasks, HTTPException

from api import deps
from api.routes import repositories, scan_start
from llm.orchestrator import LLMOrchestrator
from secrets_vault.encryption import EncryptionService
from services import stored_secrets
from services.git_tokens import clone_token
from services.stored_secrets import CredentialStoreUnavailable, UnreadableSecretError, seal, unseal
from settings.models import AddRepositoryRequest
from tests.api.memdb import MemDB

TOKEN = "typed-token"  # noqa: S105 - made up


@pytest.fixture
def service(monkeypatch):
    lasting = EncryptionService(EncryptionService.generate_key())
    for function in (seal, unseal, stored_secrets.encrypt_plaintext_secrets):
        monkeypatch.setattr(function, "__defaults__", (*function.__defaults__[:-1], lasting))
    return lasting


def test_round_trip(service):
    stored = seal(TOKEN)
    assert TOKEN not in stored and unseal(stored) == TOKEN
    assert unseal("from-before") == "from-before"
    assert seal(None) is seal("") is unseal(None) is None


def test_another_key_is_an_error_not_a_wrong_token(service):
    other = EncryptionService(EncryptionService.generate_key())
    with pytest.raises(UnreadableSecretError, match="ENCRYPTION_MASTER_KEY"):
        unseal(seal(TOKEN, other))


def test_refuses_a_key_that_is_lost_on_restart(monkeypatch):
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    with pytest.raises(CredentialStoreUnavailable):
        seal(TOKEN, EncryptionService())


class _Git:
    async def add_public_repository(self, **kwargs):
        assert kwargs["access_token"] == TOKEN  # the provider needs the real one
        doc = {"repo_id": "github_1", "name": "demo", "clone_url": "https://github.com/a/demo.git"}
        return {"success": True, "repository": {**doc, "added_via": "direct_url"}}


@pytest.mark.asyncio
async def test_added_token_is_stored_encrypted_and_cloned_with(service):
    db = MemDB()
    request = AddRepositoryRequest(
        provider="github", repo_url="https://github.com/a/demo", access_token=TOKEN
    )
    result = await repositories.add_repository(request, db=db, git=_Git())
    repo = await db.repositories.find_one({"id": "github_1"})
    assert TOKEN not in str(repo) and TOKEN not in str(result)
    assert await clone_token(None, repo) == TOKEN


@pytest.mark.asyncio
async def test_scan_with_an_unreadable_token_explains_itself(service):
    db = MemDB()
    other = EncryptionService(EncryptionService.generate_key())
    await db.repositories.insert_one({"id": "r", "url": "https://x.io/a", "access_token": seal(TOKEN, other)})
    with pytest.raises(HTTPException) as error:
        await scan_start.start_scan("r", BackgroundTasks(), db=db, git=None)
    assert error.value.status_code == 409 and "add it again" in error.value.detail
    assert not db.scans.docs


async def _old_db():
    db = MemDB()
    await db.repositories.insert_many(
        [
            {"_id": 1, "id": "a", "tenant_id": "x", "access_token": TOKEN},
            {"_id": 2, "id": "b", "access_token": None},
            {"_id": 3, "id": "c", "access_token": seal("sealed")},
        ]
    )
    await db.settings.insert_many(
        [
            {"_id": 1, "type": "api_keys", "openai_key": TOKEN},
            {"_id": 2, "category": "llm_api_keys", "key": "github_token", "value": TOKEN, "encrypted": False},
            {"_id": 3, "category": "scanner_config", "key": "enable_x", "value": True, "encrypted": False},
        ]
    )
    return db


@pytest.mark.asyncio
async def test_old_plain_text_is_encrypted_once(service):
    db = await _old_db()
    assert await stored_secrets.encrypt_plaintext_secrets(db) == 3
    assert TOKEN not in str(db.repositories.docs) + str(db.settings.docs)
    assert [unseal(r["access_token"]) for r in db.repositories.docs] == [TOKEN, None, "sealed"]
    saved = db.settings.docs[1]
    assert saved["encrypted"] and service.decrypt(saved["value"]) == TOKEN
    assert db.settings.docs[2]["value"] is True
    assert await stored_secrets.encrypt_plaintext_secrets(db) == 0


@pytest.mark.asyncio
async def test_nothing_is_changed_without_a_lasting_key(service, monkeypatch, caplog):
    db = await _old_db()
    before = str(db.settings.docs) + str(db.repositories.docs)
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    assert await stored_secrets.encrypt_plaintext_secrets(db, EncryptionService()) == 0
    assert str(db.settings.docs) + str(db.repositories.docs) == before
    assert "ENCRYPTION_MASTER_KEY" in caplog.text and TOKEN not in caplog.text


@pytest.mark.asyncio
async def test_old_openai_key_still_works(service):
    db = await _old_db()
    await stored_secrets.encrypt_plaintext_secrets(db)
    reader = SimpleNamespace(db=db, openai_key=None, anthropic_key=None, gemini_key=None)
    await LLMOrchestrator._load_keys_from_db(reader)
    assert reader.openai_key == TOKEN and reader.anthropic_key is None


def test_add_repository_without_a_master_key(client, monkeypatch):
    def refuse(_token):
        raise CredentialStoreUnavailable("no key")

    monkeypatch.setattr(repositories, "seal", refuse)
    client.app.dependency_overrides[deps.get_db] = MemDB
    body = {"provider": "github", "repo_url": "https://github.com/a/b", "access_token": TOKEN}
    response = client.post("/api/repositories", json=body)
    assert response.status_code == 503 and "ENCRYPTION_MASTER_KEY" in response.json()["detail"]
