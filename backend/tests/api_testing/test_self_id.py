"""The scan says it knows a user's id only when one source states it without doubt."""

from __future__ import annotations

import base64
import json

from engines.api_testing.context import ContextEngine
from engines.api_testing.discovery_pass import jwt_ids, jwt_self_values
from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from tests.api_testing.board_app import CRUD, Board, run

UUID = "f3b1c0de-1111-4222-8333-444455556666"


def _jwt(claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"e30.{body}.sig"


def test_should_prefer_the_id_over_an_email_however_they_sort():
    engine = ContextEngine()
    session = IdentitySession(
        identity_from_auth_config("primary", {"bearer_token": _jwt({"id": UUID, "email": "a@x.test"})}), None
    )
    engine.add_self("primary", *jwt_self_values(session))
    for value, rank in jwt_ids(session):
        engine.add_id("primary", value, rank)
    assert engine.user_id("primary") == UUID
    assert "a@x.test" in engine.self_values["primary"]


def test_should_not_know_an_id_from_an_email_alone():
    engine = ContextEngine()
    engine.add_self("primary", "a@x.test")
    assert engine.user_id("primary") is None


def test_should_not_pick_between_two_sources_that_disagree():
    engine = ContextEngine()
    engine.add_id("primary", "5", 2)
    engine.add_id("primary", "6", 2)
    assert engine.user_id("primary") is None
    engine.add_id("primary", "7", 0)
    assert engine.user_id("primary") == "7"


def test_should_not_tie_a_value_two_users_share_to_either():
    engine = ContextEngine()
    engine.add_self("primary", "tenant-1")
    engine.add_self("secondary", "tenant-1")
    assert engine.owner_identity("tenant-1") is None


def test_should_say_the_forged_owner_test_could_not_run_without_an_id():
    opaque = {"primary_auth": {"bearer_token": "tA"}, "secondary_auth": {"bearer_token": "tB"}}
    result = run(Board(obeys_owner=True, owner_key=None), CRUD, **opaque)
    entry = [e for e in result["summary"]["inconclusive"] if e["test_id"] == "FK-MA001"]
    assert entry and "own id" in entry[0]["reason"]
