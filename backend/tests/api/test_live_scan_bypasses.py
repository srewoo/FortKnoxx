"""Ways around the live-scan target rules that a review found (ADR-021)."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from tests.api.live_target_support import (  # noqa: F401 - fixtures
    PRIVATE,
    PUBLIC,
    approval,
    audit,
    closed_wire,
    prove,
    register,
    token,
)
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

SCANS = "/api/scans/repo-1"
URL = "/api/repositories/repo-1/dast-target"
# urllib3 (Schemathesis) ends the authority at a backslash; urllib.parse does not.
DISGUISED = [
    "https://evil.example.net\\@app.example.com/",
    "http://169.254.169.254\\@app.example.com/",
    "https://evil.example.net@app.example.com/",
    "https://app.example.com\\.evil.example.net/",
    "https://app.example.com/\\evil",
    "https://app.example.com /x",
    "https://app.example.com/\tx",
    "https://app.example.com%2f@evil.example.net/",
]


def _post(client, db, route, body, role=UserRole.DEVELOPER):
    return client.post(f"{SCANS}/{route}", headers=token(db, role), json=body)


def _put(client, db, body, role=UserRole.DEVELOPER):
    return client.put(URL, headers=token(db, role), json=body)


# --- one reading of every address -------------------------------------------


@pytest.mark.parametrize("url", DISGUISED)
@pytest.mark.parametrize(("kind", "field"), [("dast", "target_url"), ("api-scan", "target_url"),
                                             ("recon", "target_url"), ("api-scan", "openapi_url")])  # fmt: skip
def test_should_refuse_an_address_that_two_parsers_read_differently(client, db, wire, kind, field, url):
    register(db)
    prove(db)

    answer = _post(client, db, kind, {field: url})

    assert answer.status_code == 400 and wire == [] and len(db.scans.docs) == 3, answer.text


@pytest.mark.parametrize("url", [*DISGUISED, "http://10.0.0.77:8090\\@10.0.0.5:3000"])
@pytest.mark.parametrize("field", ["target_url", "openapi_url"])
def test_should_not_store_an_address_that_two_parsers_read_differently(client, db, wire, field, url):
    register(db, PRIVATE, allow_private_dast=True)

    answer = _put(client, db, {"target_url": PRIVATE, field: url})

    assert answer.status_code == 400, answer.text
    assert db.repositories.docs[0]["target_url"] == PRIVATE


def test_should_refuse_to_scan_a_disguised_address_stored_before_the_rule(client, db, wire):
    register(db, "https://evil.example.net\\@app.example.com/")
    prove(db)

    answer = _post(client, db, "dast", {})

    assert answer.status_code == 400 and wire == [], answer.text


def test_should_pass_scanners_the_rebuilt_address(client, db, wire):
    register(db)
    prove(db)

    answer = _post(client, db, "api-scan", {"target_url": "HTTPS://APP.example.com./v1?x=1#frag"})

    assert answer.status_code == 200, answer.text
    assert wire[-1]["target_url"] == "https://app.example.com/v1?x=1"


# --- the registered scheme, host and port -----------------------------------


@pytest.mark.parametrize("target", ["http://10.0.0.5:8090/", "https://10.0.0.5:3000/", "http://10.0.0.5/"])
@pytest.mark.parametrize("kind", ["dast", "api-scan", "recon"])
def test_should_not_let_a_request_choose_another_port_or_scheme(client, db, wire, kind, target):
    register(db, PRIVATE, allow_private_dast=True)

    answer = _post(client, db, kind, {"target_url": target})

    assert answer.status_code == 400 and wire == [], answer.text


def test_should_let_a_request_choose_a_path_on_the_registered_address(client, db, wire):
    register(db)

    assert _post(client, db, "dast", {"target_url": "https://app.example.com:443/app"}).status_code == 200


# --- production under another spelling --------------------------------------

ALIASES = ["https://app.example.com.", "https://93.184.216.34", "https://APP.example.com:8443"]


@pytest.mark.parametrize("url", ALIASES)
def test_should_not_register_a_production_server_as_staging_by_another_name(client, db, wire, url):
    register(db, repo=1, target_environment="production")

    answer = _put(client, db, {"target_url": url, "environment": "staging"})

    assert answer.status_code == 403, answer.text


@pytest.mark.parametrize("url", ALIASES)
def test_should_treat_a_shared_server_as_production_when_the_scan_starts(client, db, wire, url):
    """The other repository became production after this one was registered."""
    register(db, url.rstrip("."))
    register(db, repo=1, target_environment="production")
    prove(db, host=url.split("//")[1].split(":")[0].rstrip(".").lower())

    answer = _post(client, db, "dast", {"enable_write_access": True}, role=UserRole.ADMIN)

    assert answer.status_code == 403 and wire == [], answer.text


def test_should_leave_a_staging_server_of_its_own_alone(client, db, wire):
    register(db, "https://other.example.com")
    register(db, repo=1, target_environment="production")
    prove(db, host="other.example.com")

    assert _post(client, db, "dast", {"enable_write_access": True}).status_code == 200


# --- production targets moved, and unstated environments --------------------


@pytest.mark.parametrize("change", [
    {"target_url": "https://app.example.com:9999"},
    {"target_url": "http://app.example.com"},
    {"target_url": PUBLIC, "openapi_url": "https://other.example.com/openapi.json"},
])  # fmt: skip
def test_should_need_the_permission_to_move_a_production_address(client, db, wire, change):
    register(db, target_environment="production")

    assert _put(client, db, change).status_code == 403
    assert _put(client, db, change, role=UserRole.SECURITY_LEAD).status_code == 200
    (event,) = audit(db, "repository.target_changed")
    assert event["diff"]["new"]["target_url"] == change["target_url"]


def test_should_let_a_developer_add_a_description_on_the_production_target(client, db, wire):
    register(db, target_environment="production")

    answer = _put(client, db, {"target_url": PUBLIC, "openapi_url": f"{PUBLIC}/openapi.json"})

    assert answer.status_code == 200, answer.text


def test_should_treat_a_stored_target_without_an_environment_as_production(client, db, wire):
    repo = register(db)
    del repo["target_environment"]
    prove(db)

    answer = _post(client, db, "dast", {"enable_write_access": True})

    assert answer.status_code == 403 and wire == [], answer.text
    assert _put(client, db, {"target_url": PUBLIC, "environment": "staging"}).status_code == 403
