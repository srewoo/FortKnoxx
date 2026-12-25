"""An administrator reading a user's record is not a flaw; one user reading another's still is."""

from __future__ import annotations

import asyncio

import pytest

from engines.agent_pentest.hypotheses import Claim, run_hypothesis
from engines.agent_pentest.scope import Scope
from engines.agent_pentest.session import Limits, PentestSession
from engines.api_testing.context import ContextEngine, natural_keys
from engines.api_testing.discovery_pass import explore
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from tests.api_testing.board_app import ADMIN, CRUD, Board, client_for, confirmed, run

READS = {"FK-BL001", "FK-BL012"}


def test_should_not_confirm_an_administrators_read_of_a_users_record():
    result = run(Board(), CRUD, admin_auth=ADMIN)
    assert not confirmed(result) & READS


def test_should_still_confirm_a_flaw_between_two_users_with_an_administrator_configured():
    result = run(Board(leaks=True), CRUD, admin_auth=ADMIN)
    assert "FK-BL001" in confirmed(result)
    text = " ".join(f["description"] for f in result["findings"] if f.get("proof_outcome") == "confirmed")
    assert "'admin' read" not in text


def test_should_keep_the_stored_role_of_an_administrator_used_as_an_ordinary_identity():
    stored = {"identity": Identity("boss", role="admin")}
    assert identity_from_auth_config("secondary", stored).role == "admin"


def test_should_not_confirm_reads_by_an_undeclared_administrator():
    """The second "ordinary" user is really an administrator: it lists what the first cannot."""
    second = {"bearer_token": "tAdmin", "user_id": "9"}
    app = Board()
    app.add("9", {"text": "the admin's own"})
    result = run(app, CRUD, secondary_auth=second)
    assert not confirmed(result) & READS


async def _agent_read(app: Board, *, admin: bool):
    async with client_for(app) as client:
        sessions = {
            "primary": IdentitySession(
                identity_from_auth_config("primary", {"bearer_token": "tA", "user_id": "1"}), client
            ),
            "secondary": IdentitySession(
                identity_from_auth_config("secondary", {"bearer_token": "tB", "user_id": "2"}), client
            ),
            "anonymous": IdentitySession(Identity("anonymous", role="anonymous"), client),
        }
        if admin:
            sessions["admin"] = IdentitySession(
                identity_from_auth_config("admin", ADMIN, role="admin"), client
            )
        engine = ContextEngine(item_keys=natural_keys(t for _, t in CRUD))
        await explore(engine, sessions, "https://app.test", CRUD)
        session = PentestSession(
            base_url="https://app.test",
            routes=list(CRUD),
            sessions=sessions,
            engine=engine,
            scope=Scope(allow_writes=True),
            limits=Limits(),
        )
        claim = Claim("object_read", "/api/posts/1", "primary", "secondary")
        return await run_hypothesis(session, claim, "test")


@pytest.mark.parametrize("admin", [True, False])
def test_should_not_let_an_administrators_listing_hide_a_real_read_from_the_agent(admin):
    record = asyncio.run(_agent_read(Board(leaks=True), admin=admin))
    assert record.outcome == "confirmed", record.reason


def test_should_measure_an_identity_that_alone_opens_an_administration_route():
    engine = ContextEngine()
    engine.observe("primary", "GET", "/api/admin/users", "/api/admin/users", 403, "")
    engine.observe("secondary", "GET", "/api/admin/users", "/api/admin/users", 200, "[]")
    engine.finalize()
    assert list(engine.privileged) == ["secondary"]


def test_should_measure_nobody_as_privileged_when_everyone_is_listed_the_same():
    engine = ContextEngine()
    for name in ("primary", "secondary"):
        engine.observe(name, "GET", "/api/posts", "/api/posts", 200, '[{"id": "1"}, {"id": "2"}]')
    engine.finalize()
    assert engine.privileged == {}
