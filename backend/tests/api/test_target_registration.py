"""Who may relabel a production target, or open a repository to private addresses."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.live_target_support import (  # noqa: F401 - fixtures
    PRIVATE,
    PUBLIC,
    audit,
    closed_wire,
    register,
    token,
)
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

URL = "/api/repositories/repo-1/dast-target"
AGENT = {"kind": "mcp"}


def _put(client, headers, **body):
    return client.put(URL, headers=headers, json={"target_url": PUBLIC, **body})


@pytest.mark.parametrize(
    ("role", "extra"),
    [(UserRole.DEVELOPER, {}), (UserRole.SECURITY_LEAD, AGENT), (UserRole.SECURITY_LEAD, {"kind": "mcp", "scopes": ["scan"]}),
     (UserRole.ADMIN, {"scopes": ["scan"]})],
)  # fmt: skip
@pytest.mark.parametrize("environment", ["staging", "development"])
def test_should_keep_a_production_label_against_those_it_restrains(
    client, db, wire, role, extra, environment
):
    register(db, target_environment="production")

    answer = _put(client, token(db, role, **extra), environment=environment)

    assert answer.status_code == 403, answer.text
    assert db.repositories.docs[0]["target_environment"] == "production"


def test_should_keep_the_stored_environment_when_an_update_leaves_it_out(client, db, wire):
    register(db, target_environment="production")

    answer = _put(client, token(db, UserRole.DEVELOPER))

    assert answer.status_code == 200 and answer.json()["target_environment"] == "production"


def test_should_treat_a_new_target_without_an_environment_as_production(client, db, wire):
    answer = _put(client, token(db, UserRole.DEVELOPER))

    assert answer.status_code == 200 and answer.json()["target_environment"] == "production"
    assert db.repositories.docs[0]["target_environment"] == "production"


def test_should_let_a_developer_declare_a_new_target_as_staging(client, db, wire):
    answer = _put(client, token(db, UserRole.DEVELOPER), environment="staging")

    assert answer.status_code == 200 and answer.json()["target_environment"] == "staging"


@pytest.mark.parametrize("role", [UserRole.SECURITY_LEAD, UserRole.ADMIN])
def test_should_record_who_relabelled_production_and_from_what(client, db, wire, role):
    register(db, target_environment="production")

    assert _put(client, token(db, role), environment="staging").status_code == 200

    (event,) = audit(db, "repository.target_environment_changed")
    assert (event["diff"]["old"], event["diff"]["new"]) == ("production", "staging")
    assert event["actor_id"] != "system" and event["tenant_id"] == "acme"


def test_should_not_move_a_production_target_to_another_host_without_the_permission(client, db, wire):
    register(db, target_environment="production")

    answer = client.put(
        URL, headers=token(db, UserRole.DEVELOPER), json={"target_url": "https://other.example.com"}
    )

    assert answer.status_code == 403 and db.repositories.docs[0]["target_url"] == PUBLIC


def test_should_not_let_a_second_repository_call_a_production_host_staging(client, db, wire):
    register(db, repo=1, target_environment="production")

    answer = _put(client, token(db, UserRole.DEVELOPER), environment="staging")

    assert answer.status_code == 403, answer.text


def test_should_not_let_an_agent_delete_a_production_repository_to_register_it_again(client, db, wire):
    register(db, target_environment="production")

    answer = client.delete("/api/repositories/repo-1", headers=token(db, UserRole.SECURITY_LEAD, **AGENT))

    assert answer.status_code == 403 and db.repositories.docs[0]["id"] == "repo-1"


@pytest.mark.parametrize(("role", "extra"), [(UserRole.DEVELOPER, {}), (UserRole.SECURITY_LEAD, AGENT)])
def test_should_let_only_an_admin_or_lead_allow_private_addresses(client, db, wire, role, extra):
    headers = token(db, role, **extra)

    answer = client.put(URL, headers=headers, json={"target_url": PRIVATE, "allow_private": True,
                                                    "environment": "staging"})  # fmt: skip

    assert answer.status_code == 403, answer.text
    assert not db.repositories.docs[0].get("allow_private_dast")


def test_should_audit_a_lead_allowing_private_addresses(client, db, wire):
    answer = client.put(URL, headers=token(db, UserRole.SECURITY_LEAD),
                        json={"target_url": PRIVATE, "allow_private": True, "environment": "staging"})  # fmt: skip

    assert answer.status_code == 200 and answer.json()["allow_private_dast"] is True
    (event,) = audit(db, "repository.private_targets_allowed")
    assert event["diff"]["target_url"] == PRIVATE


def test_should_not_let_a_developer_aim_an_allowed_repository_at_another_private_address(client, db, wire):
    register(db, PRIVATE, allow_private_dast=True)
    headers = token(db, UserRole.DEVELOPER)

    moved = client.put(
        URL, headers=headers, json={"target_url": "http://10.0.0.5:27017", "allow_private": True}
    )
    kept = client.put(URL, headers=headers, json={"target_url": f"{PRIVATE}/app", "allow_private": True})
    spec = client.put(
        URL, headers=headers, json={"target_url": PRIVATE, "openapi_url": "http://10.0.0.7/openapi.json"}
    )

    assert (moved.status_code, kept.status_code, spec.status_code) == (403, 200, 403)


@pytest.mark.parametrize("url", ["http://127.0.0.1:3000", "http://169.254.169.254/", "http://localhost/"])
def test_should_still_block_loopback_and_metadata_for_an_admin(client, db, wire, url):
    answer = client.put(
        URL, headers=token(db, UserRole.ADMIN), json={"target_url": url, "allow_private": True}
    )

    assert answer.status_code == 400
