"""What a live scan may be pointed at: registered target, proof of control, production approval."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.live_target_support import (  # noqa: F401 - fixtures
    PRIVATE,
    PUBLIC,
    approval,
    closed_wire,
    prove,
    register,
    token,
)
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

SCANS = "/api/scans/repo-1"
PEOPLE = [UserRole.DEVELOPER, UserRole.SECURITY_LEAD, UserRole.ADMIN]
INTRUSIVE = [
    ("dast", {"enable_write_access": True}),
    ("dast", {"enable_nosql": True}),
    ("dast", {"enable_jwt_tampering": True}),
    ("dast", {"enable_access_suite": True}),
    ("dast", {"enable_schemathesis": True}),
    ("dast", {"enable_zap": True, "profile": "active"}),
    ("dast", {"enable_nuclei": True}),
    ("api-scan", {}),
    ("recon", {}),
]


def _start(client, db, route, body=None, role=UserRole.DEVELOPER, **token_kwargs):
    return client.post(f"{SCANS}/{route}", headers=token(db, role, **token_kwargs), json=body or {})


# --- no registered target ---------------------------------------------------


@pytest.mark.parametrize("kind", ["dast", "api-scan", "recon"])
@pytest.mark.parametrize("body", [{}, {"target_url": "https://github.com/other/thing"}])
def test_should_not_scan_the_host_of_the_clone_url(client, db, wire, kind, body):
    answer = _start(client, db, kind, body, role=UserRole.ADMIN)

    assert answer.status_code == 400 and "dast-target" in answer.json()["detail"], answer.text
    assert wire == [] and len(db.scans.docs) == 3


# --- proof of control -------------------------------------------------------


@pytest.mark.parametrize(("kind", "body"), INTRUSIVE)
@pytest.mark.parametrize("role", PEOPLE)
def test_should_refuse_attack_traffic_to_a_public_host_without_proof(client, db, wire, kind, body, role):
    register(db)

    answer = _start(client, db, kind, body, role)

    assert answer.status_code == 409, answer.text
    challenge = db.repositories.docs[0]["target_verification"]["token"]
    detail = answer.json()["detail"]
    assert f"{PUBLIC}/.well-known/fortknoxx-verification.txt" in detail and challenge in detail
    assert "/api/repositories/repo-1/target-verification/check" in detail
    assert wire == [] and len(db.scans.docs) == 3


def test_should_keep_the_same_challenge_across_refusals(client, db, wire):
    register(db)

    first = _start(client, db, "recon").json()["detail"]

    assert _start(client, db, "recon").json()["detail"] == first


@pytest.mark.parametrize(("kind", "body"), [("dast", {}), ("api-scan", {"enable_schemathesis": False}),
                                            ("dast", {"enable_zap": True})])  # fmt: skip
def test_should_run_passive_checks_without_proof(client, db, wire, kind, body):
    register(db)

    assert _start(client, db, kind, body).status_code == 200


@pytest.mark.parametrize(("kind", "body"), INTRUSIVE)
def test_should_run_the_attack_checks_once_control_is_proven(client, db, wire, kind, body):
    register(db)
    prove(db)

    assert _start(client, db, kind, body).status_code == 200


def test_should_need_no_proof_for_a_private_host_the_repository_allows(client, db, wire):
    register(db, PRIVATE, allow_private_dast=True)

    assert _start(client, db, "dast", {"enable_write_access": True}).status_code == 200


@pytest.mark.parametrize("kind", ["dast", "api-scan", "recon"])
def test_should_ignore_a_request_that_allows_private_addresses_for_itself(client, db, wire, kind):
    register(db, "http://internal.example.com")

    answer = _start(client, db, kind, {"allow_private": True}, role=UserRole.ADMIN)

    assert answer.status_code == 400 and wire == [] and len(db.scans.docs) == 3


def test_target_verification_should_exist_without_the_experimental_flag(client, db, wire, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    register(db)

    answer = client.post(
        "/api/repositories/repo-1/target-verification", headers=token(db, UserRole.DEVELOPER)
    )

    assert answer.status_code == 200 and answer.json()["publish_at"].startswith(PUBLIC)


# --- production -------------------------------------------------------------


def _production(db, **fields):
    register(db, target_environment="production", **fields)
    prove(db)


@pytest.mark.parametrize(
    ("role", "extra"), [(UserRole.DEVELOPER, {}), (UserRole.SECURITY_LEAD, {"kind": "mcp"})]
)
def test_should_keep_developers_and_agents_off_production(client, db, wire, role, extra):
    _production(db)

    answer = _start(client, db, "dast", {"authorization_id": approval(db, ["dast"])}, role, **extra)

    assert answer.status_code == 403 and wire == []


@pytest.mark.parametrize(("kind", "body"), [i for i in INTRUSIVE if "enable_access_suite" not in i[1]])
def test_should_need_the_step_named_in_the_approval(client, db, wire, kind, body):
    _production(db)
    body = {**body, "authorization_id": approval(db, ["dast"])}

    answer = _start(client, db, kind, body, UserRole.SECURITY_LEAD)

    assert answer.status_code == 403, answer.text
    assert "dast_write" in answer.json()["detail"] or "dast_active" in answer.json()["detail"]
    assert wire == [] and len(db.scans.docs) == 3


@pytest.mark.parametrize(("actions", "granted"), [(["dast"], []), (["dast", "dast_write"], ["dast_write"]),
                                                  (["dast", "dast_write", "dast_active"],
                                                   ["dast_active", "dast_write"])])  # fmt: skip
def test_should_pass_the_approved_steps_to_the_scan(client, db, wire, actions, granted):
    _production(db)
    body = {"enable_access_suite": True, "authorization_id": approval(db, actions)}

    assert _start(client, db, "dast", body, UserRole.ADMIN).status_code == 200

    assert db.scans.docs[-1]["job"]["options"]["production_steps"] == granted
    assert db.scans.docs[-1]["authorization_id"] == body["authorization_id"]


def test_an_approver_should_be_able_to_name_the_write_and_active_steps(client, db, wire):
    body = {"repo_id": "repo-1", "environment": "production", "reason": "release check of the live app",
            "actions": ["dast", "dast_write", "dast_active"]}  # fmt: skip

    answer = client.post("/api/approvals", headers=token(db, UserRole.SECURITY_LEAD), json=body)

    assert answer.status_code == 201, answer.text


# --- the API description ----------------------------------------------------


@pytest.mark.parametrize("spec", ["file:///etc/passwd", "/etc/passwd", "https://other.example.com/openapi.json",
                                  "http://app.example.com/openapi.json", "https://app.example.com:8443/o.json",
                                  "http://169.254.169.254/latest", "--hypothesis-seed=1"])  # fmt: skip
def test_should_refuse_an_api_description_from_elsewhere(client, db, wire, spec):
    register(db)
    prove(db)

    answer = _start(client, db, "api-scan", {"openapi_url": spec})

    assert answer.status_code == 400 and wire == [], answer.text


@pytest.mark.parametrize(("body", "used"), [
    ({}, "https://other.example.com/spec.json"),
    ({"openapi_url": "https://other.example.com/spec.json"}, "https://other.example.com/spec.json"),
    ({"openapi_url": "https://app.example.com:443/v2.json"}, "https://app.example.com:443/v2.json"),
])  # fmt: skip
def test_should_use_the_registered_description_or_one_on_the_target(client, db, wire, body, used):
    register(db, openapi_url="https://other.example.com/spec.json")
    prove(db)

    assert _start(client, db, "api-scan", body).status_code == 200

    assert wire[-1]["openapi_url"] == used


def test_should_record_who_asked_for_the_scan_and_on_what_authority(client, db, wire):
    """ADR-028: a report prints these facts as they were at the start; they cannot be added later."""
    register(db)
    prove(db)

    assert _start(client, db, "dast", {}).status_code == 200

    record = db.scans.docs[-1]["engagement"]
    assert record["kind"] == "live" and record["requested_by"]["principal_kind"] == "api_token"
    assert record["target"] == {
        "url": PUBLIC,
        "environment": "staging",
        "environment_source": "repository setting",
    }
    assert record["control_proof"]["status"] == "verified" and record["approvals"] == []
    assert "auth_config" not in str(record) and "password" not in str(record)
