"""FK-BL014 on a vulnerable, a directory-like, a public and a safe app."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.scan_access import _not_already_proven, _once_per_field

ACCOUNTS = [
    {"id": 1, "email": "a@x.io", "role": "customer", "lastLogin": "x", "password": "x", "hash": "x"},
    {"id": 2, "email": "b@x.io", "role": "customer", "lastLogin": "x", "password": "x", "hash": "x"},
]


def _app(*, everyone: bool, anonymous: bool = False, fields=("id", "email", "role", "lastLogin")):
    def handle(request: httpx.Request) -> httpx.Response:
        who = request.headers.get("Authorization", "")
        if request.url.path == "/api/me":  # what shows the test users are signed in
            return httpx.Response(200 if who else 401, json={})
        if request.url.path != "/api/users" or (not who and not anonymous):
            return httpx.Response(401 if not who else 404, json={})
        rows = ACCOUNTS if everyone else [a for a in ACCOUNTS if a["email"].startswith(who[-1])]
        return httpx.Response(200, json={"data": [{k: r[k] for k in fields} for r in rows]})

    return httpx.MockTransport(handle)


async def _outcome(transport) -> str | None:
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("GET", "/api/users")],
        primary_auth={"bearer_token": "a", "user_id": "a@x.io"},
        secondary_auth={"bearer_token": "b", "user_id": "b@x.io"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        found = (await run_access_tests(config, client))["findings"]
    return next((f["proof_outcome"] for f in found if f["test_id"] == "FK-BL014"), None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("app", "outcome"),
    [
        (_app(everyone=True), "confirmed"),
        (_app(everyone=True, fields=("id", "email", "password")), "confirmed"),
        (_app(everyone=True, fields=("id", "email")), "likely"),  # may be a directory by design
        (_app(everyone=True, fields=("id", "email", "role")), "likely"),  # a list of team members
        (_app(everyone=True, fields=("id", "email", "hash")), "likely"),  # a list of commits
        (_app(everyone=True, anonymous=True), "informational"),  # public: not an access difference
        (_app(everyone=False), None),
    ],
)
async def test_account_list(app, outcome):
    assert await _outcome(app) == outcome


def test_a_secret_in_a_proven_route_is_reported_once():
    proven = [
        {"file_path": "/books/{title}", "proof_outcome": "confirmed", "test_id": "FK-BL001"},
        {"file_path": "/other", "proof_outcome": "confirmed", "test_id": "FK-BL005"},  # a write proof
    ]
    exposed = [{"file_path": "/books/a"}, {"file_path": "/books/a/b"}, {"file_path": "/other"}]
    assert [f["file_path"] for f in _not_already_proven(exposed, proven)] == ["/books/a/b", "/other"]


def test_a_field_every_user_receives_is_one_finding():
    def seen(identity, location):
        evidence = {"endpoint": "GET /memories", "location": location, "identity": identity}
        return {"rule_id": "FK-SDE002-x", "evidence": evidence, "description": "d."}

    found = _once_per_field([seen("a", "$[0].password"), seen("b", "$[3].password"), seen("a", "$.token")])
    assert [(f["evidence"]["location"], f["seen_as"]) for f in found] == [
        ("$[0].password", ["a", "b"]),
        ("$.token", ["a"]),
    ]
    assert found[0]["description"].endswith("Received as: a, b.")
