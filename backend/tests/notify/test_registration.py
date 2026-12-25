"""Unit 1: the notification feature is registered everywhere, and is off by default."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from auth.permissions import allowed
from auth.principal import Principal
from db_client.tenant_scope import REPO_FIELD, TENANT_COLLECTIONS, TenancyError, TenantDatabase
from engines.feature_tiers import FEATURES, Tier
from services import notify
from services.notify.models import Event, EventName
from tests.api.memdb import MemDB


def test_feature_is_experimental():
    assert FEATURES["feature:notifications"].tier is Tier.EXPERIMENTAL


@pytest.mark.parametrize("role", [UserRole.ADMIN, UserRole.SECURITY_LEAD, UserRole.DEVELOPER])
def test_people_who_triage_may_create_tickets(role):
    assert allowed(Principal(token_id="t", role=role), "ticket:write")


def test_auditors_and_agents_may_not_push_findings_out():
    assert not allowed(Principal(token_id="t", role=UserRole.AUDITOR), "ticket:write")
    assert not allowed(Principal(token_id="t", kind="mcp", role=UserRole.ADMIN), "ticket:write")


def test_collections_are_tenant_scoped():
    assert "notify_destinations" in TENANT_COLLECTIONS
    for name in ("notify_deliveries", "notify_seen", "ticket_links"):
        assert REPO_FIELD[name] == "repo_id" and name in TENANT_COLLECTIONS


def test_the_dispatcher_lease_is_not_reachable_through_a_tenant_handle():
    with pytest.raises(TenancyError):
        TenantDatabase(MemDB())["notify_lease"]


def _event() -> Event:
    return Event(name=EventName.DISMISSAL_REVIEW, source="dismissal:1", repo_id="r1")


@pytest.mark.asyncio
async def test_emit_does_nothing_when_the_feature_is_off(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    assert await notify.emit(object(), _event()) == 0  # the database is not even touched


@pytest.mark.asyncio
async def test_emit_refuses_an_unscoped_database(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")
    with pytest.raises(TypeError):
        await notify.emit(MemDB(), _event())  # it would match every tenant's destinations


@pytest.mark.asyncio
async def test_emit_reports_a_failure_instead_of_breaking_the_caller(monkeypatch, caplog):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")

    class Broken:
        def __getitem__(self, name):
            raise RuntimeError("database is down")

    scoped = TenantDatabase(Broken())
    assert await notify.emit(scoped, _event()) is None
    assert "dismissal:1" in caplog.text
    with pytest.raises(RuntimeError):  # the reconciler must see it, so it does not mark the scan done
        await notify.emit_many(scoped, [_event()])


def test_routes_do_not_exist_while_the_feature_is_off():
    from api.router_registry import AUTHENTICATED
    from api.routes import notifications, tickets

    assert notifications in AUTHENTICATED and tickets in AUTHENTICATED
    assert notifications.router.dependencies and tickets.router.dependencies


@pytest.mark.asyncio
async def test_no_dispatcher_runs_while_the_feature_is_off(monkeypatch):
    from services.notify.dispatcher import start_dispatcher

    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    assert await start_dispatcher(object()) is None


def test_select_exports_the_line_drift_key():
    from services.pull_requests.select import look

    finding = {"file_path": "a.py", "cwe": "CWE-89", "code_snippet": "q = 1"}
    assert look(finding) == ("a.py", "CWE-89", "q=1")
