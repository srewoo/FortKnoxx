"""Tests for services.audit_writer.

These tests don't talk to a real Postgres. They inject a fake session
factory so we can assert on what would have been persisted. The live
Postgres path is covered by Phase 9 testcontainers integration tests.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

import pytest

from services.audit_writer import record_audit


class _FakeSession:
    def __init__(self):
        self.added: list = []
        self.committed = False

    def add(self, row):
        self.added.append(row)


def _make_factory():
    captured = {"sessions": []}

    @asynccontextmanager
    async def factory():
        s = _FakeSession()
        captured["sessions"].append(s)
        try:
            yield s
            s.committed = True
        except Exception:
            raise

    return factory, captured


@pytest.mark.asyncio
async def test_writes_row_when_factory_provided():
    factory, captured = _make_factory()

    ok = await record_audit(
        action="repository.deleted",
        target_type="repository",
        target_id="repo-123",
        diff={"reason": "user-request"},
        session_factory=factory,
    )

    assert ok is True
    assert len(captured["sessions"]) == 1
    session = captured["sessions"][0]
    assert session.committed is True
    assert len(session.added) == 1
    row = session.added[0]
    assert row.action == "repository.deleted"
    assert row.target_type == "repository"
    assert row.target_id == "repo-123"
    assert row.diff == {"reason": "user-request"}


@pytest.mark.asyncio
async def test_uses_system_identity_when_actor_not_provided():
    factory, captured = _make_factory()
    await record_audit(
        action="x", target_type="y", target_id="z", session_factory=factory,
    )
    row = captured["sessions"][0].added[0]
    assert isinstance(row.tenant_id, uuid.UUID)
    assert isinstance(row.actor_id, uuid.UUID)


@pytest.mark.asyncio
async def test_respects_explicit_actor_and_tenant():
    factory, captured = _make_factory()
    actor = uuid.uuid4()
    tenant = uuid.uuid4()
    await record_audit(
        action="x", target_type="y", target_id="z",
        actor_id=actor, tenant_id=tenant, trace_id="trace-abc",
        session_factory=factory,
    )
    row = captured["sessions"][0].added[0]
    assert row.actor_id == actor
    assert row.tenant_id == tenant
    assert row.trace_id == "trace-abc"


@pytest.mark.asyncio
async def test_postgres_disabled_without_db_bound_skips(monkeypatch):
    from api import deps

    monkeypatch.delenv("POSTGRES_DSN", raising=False)
    monkeypatch.setattr(deps.state, "db", None)
    assert await record_audit(action="x", target_type="y", target_id="z") is False


class _FakeAuditCollection:
    def __init__(self, fail: bool = False):
        self.docs: list[dict] = []
        self.fail = fail

    async def insert_one(self, doc):
        if self.fail:
            raise RuntimeError("mongo down")
        self.docs.append(doc)


@pytest.mark.asyncio
async def test_postgres_disabled_appends_to_mongo_audit_log(monkeypatch):
    from types import SimpleNamespace

    from api import deps

    audit = _FakeAuditCollection()
    monkeypatch.delenv("POSTGRES_DSN", raising=False)
    monkeypatch.setattr(deps.state, "db", SimpleNamespace(audit_log=audit))
    ok = await record_audit(action="repository.deleted", target_type="repository", target_id="r1",
                            diff={"by": "admin"})
    assert ok is True
    doc = audit.docs[0]
    assert (doc["action"], doc["target_id"], doc["diff"]) == ("repository.deleted", "r1", {"by": "admin"})
    assert doc["tenant_id"] and doc["actor_id"] and doc["ts"]


@pytest.mark.asyncio
async def test_mongo_audit_failure_never_raises(monkeypatch):
    from types import SimpleNamespace

    from api import deps

    monkeypatch.delenv("POSTGRES_DSN", raising=False)
    monkeypatch.setattr(deps.state, "db", SimpleNamespace(audit_log=_FakeAuditCollection(fail=True)))
    assert await record_audit(action="x", target_type="y", target_id="z") is False


@pytest.mark.asyncio
async def test_swallows_session_error_does_not_raise():
    @asynccontextmanager
    async def broken_factory():
        raise RuntimeError("connection refused")
        yield  # pragma: no cover

    ok = await record_audit(
        action="x", target_type="y", target_id="z",
        session_factory=broken_factory,
    )
    assert ok is False


@pytest.mark.asyncio
async def test_diff_defaults_to_empty_dict():
    factory, captured = _make_factory()
    await record_audit(
        action="x", target_type="y", target_id="z", session_factory=factory,
    )
    row = captured["sessions"][0].added[0]
    assert row.diff == {}


@pytest.mark.asyncio
async def test_target_id_coerced_to_string():
    factory, captured = _make_factory()
    await record_audit(
        action="x", target_type="y", target_id=42, session_factory=factory,
    )
    row = captured["sessions"][0].added[0]
    assert row.target_id == "42"
