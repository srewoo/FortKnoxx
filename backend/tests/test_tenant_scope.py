"""The data layer refuses to cross tenants even when a handler forgets to."""

from __future__ import annotations

import asyncio

import pytest

from auth.models import UserRole
from auth.principal import Principal, reset_current_principal, set_current_principal
from db_client.tenant_scope import TenancyError, TenantDatabase
from tests.api.memdb import MemDB

ACME = Principal("a", tenant_id="acme", role=UserRole.ADMIN)
DEV = Principal("d", tenant_id="acme", role=UserRole.DEVELOPER, repo_ids=frozenset({"r1"}))


@pytest.fixture
def raw():
    mem = MemDB()
    mem.scans.docs += [
        {"id": "s1", "repo_id": "r1", "tenant_id": "acme"},
        {"id": "s2", "repo_id": "r2", "tenant_id": "acme"},
        {"id": "s3", "repo_id": "r3", "tenant_id": "globex"},
    ]
    return mem


def _run(coro):
    return asyncio.run(coro)


def test_reads_updates_and_deletes_stay_inside_the_tenant(raw):
    db = TenantDatabase(raw, ACME)
    assert _run(db.scans.find_one({"id": "s3"})) is None
    assert (
        _run(db.scans.find_one({"id": "s3", "tenant_id": "globex"})) is None
    )  # caller's value is overridden
    assert _run(db.scans.update_one({"id": "s3"}, {"$set": {"x": 1}})).matched_count == 0
    assert _run(db.scans.delete_many({})).deleted_count == 2
    assert [d["id"] for d in raw.scans.docs] == ["s3"]


def test_restricted_roles_only_reach_assigned_repositories(raw):
    db = TenantDatabase(raw, DEV)
    assert [d["id"] for d in _run(db.scans.find({}).to_list(10))] == ["s1"]
    assert _run(db.scans.find_one({"repo_id": "r2"})) is None
    with pytest.raises(TenancyError):
        _run(db.scans.insert_one({"id": "s9", "repo_id": "r2"}))


def test_inserts_are_stamped_and_updates_cannot_move_documents(raw):
    db = TenantDatabase(raw, ACME)
    _run(db.scans.insert_one({"id": "s4", "repo_id": "r1", "tenant_id": "globex"}))
    assert raw.scans.docs[-1]["tenant_id"] == "acme"
    _run(db.scans.update_one({"id": "s4"}, {"$set": {"tenant_id": "globex", "n": 1}}))
    assert (raw.scans.docs[-1]["tenant_id"], raw.scans.docs[-1]["n"]) == ("acme", 1)


@pytest.mark.parametrize("stage", ["$lookup", "$unionWith", "$out", "$merge", "$graphLookup"])
def test_aggregation_cannot_reach_other_collections(raw, stage):
    with pytest.raises(TenancyError):
        TenantDatabase(raw, ACME).scans.aggregate([{stage: {}}])


def test_unlisted_operations_and_system_collections_are_refused(raw):
    db = TenantDatabase(raw, ACME)
    with pytest.raises(TenancyError):
        db.scans.bulk_write([])
    with pytest.raises(TenancyError):
        db.tenants  # noqa: B018


def test_long_lived_services_follow_the_current_caller(raw):
    db = TenantDatabase(raw)  # no fixed principal: settings manager, LLM orchestrator
    token = set_current_principal(Principal("g", tenant_id="globex", role=UserRole.ADMIN))
    try:
        assert _run(db.scans.find_one({}))["id"] == "s3"
    finally:
        reset_current_principal(token)


def test_provider_keys_never_cross_tenants(monkeypatch):
    from llm.tenant_orchestrator import TenantOrchestrator
    from settings.manager import SettingsManager
    from settings.models import SettingCategory

    monkeypatch.setenv("OPENAI_API_KEY", "operator-key")
    raw = MemDB()
    manager = SettingsManager(TenantDatabase(raw))
    shared = TenantOrchestrator(db=TenantDatabase(raw), settings_manager=manager)

    async def key_seen_by(tenant: str, own: str | None = None):
        token = set_current_principal(Principal("t", tenant_id=tenant, role=UserRole.ADMIN))
        try:
            if own:
                await manager.set_setting(SettingCategory.LLM_API_KEYS, "openai_api_key", own, encrypt=False)
            await shared._load_keys()
            return shared.openai_key
        finally:
            reset_current_principal(token)

    assert _run(key_seen_by("acme", "acme-key")) == "acme-key"
    assert _run(key_seen_by("globex")) is None  # neither acme's nor the operator's
    assert _run(key_seen_by("default")) == "operator-key"
