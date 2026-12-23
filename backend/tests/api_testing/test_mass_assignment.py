"""FK-MA002: a user cannot grant themselves a privileged field on create."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.checks.mass_assignment import privilege_mass_assignment_proof
from engines.api_testing.identities import Identity, IdentitySession


def _session(transport):
    return IdentitySession(Identity("primary", static_material=None), httpx.AsyncClient(transport=transport))


def _users_app(*, honour_role: bool, always_admin: bool = False):
    """A sign-up endpoint. honour_role copies a client role; always_admin returns admin for everyone."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(204)
        body = json.loads(request.content or b"{}")
        role = "admin" if always_admin else (body.get("role") if honour_role else None)
        return httpx.Response(
            201, json={"data": {"id": "u1", "email": body.get("email"), "role": role or "customer"}}
        )

    return httpx.MockTransport(handle)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("app", "outcome"),
    [
        (_users_app(honour_role=True), "confirmed"),
        (_users_app(honour_role=False), "not_vulnerable"),
        # A server that is always admin (regardless of input) is not a mass-assignment finding: the control catches it.
        # Always-admin regardless of input is a broken default, not a mass-assignment flaw this check owns.
        (_users_app(honour_role=False, always_admin=True), "not_vulnerable"),
    ],
)
async def test_privilege_mass_assignment(app, outcome):
    from engines.api_testing.proof import run_proof

    async with httpx.AsyncClient(transport=app) as client:
        session = IdentitySession(Identity("primary"), client)
        result = await run_proof(
            privilege_mass_assignment_proof("http://app.test/api/Users", creator=session)
        )
    assert result.outcome == outcome


@pytest.mark.asyncio
async def test_it_runs_inside_the_access_suite_for_a_writable_collection():
    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/Users":
            body = json.loads(request.content or b"{}")
            return httpx.Response(201, json={"id": "1", "role": body.get("role", "customer")})
        return httpx.Response(200, json=[])

    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("POST", "/api/Users"), ("PUT", "/api/Users/{id}"), ("DELETE", "/api/Users/{id}")],
        primary_auth={"bearer_token": "a", "user_id": "a"},
        secondary_auth={"bearer_token": "b", "user_id": "b"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        found = (await run_access_tests(config, client))["findings"]
    assert any(f["test_id"] == "FK-MA002" and f["proof_outcome"] == "confirmed" for f in found)


@pytest.mark.asyncio
async def test_not_attempted_on_a_production_target():
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("POST", "/api/Users"), ("PUT", "/api/Users/{id}")],
        primary_auth={"bearer_token": "a"},
        secondary_auth={"bearer_token": "b"},
        seed_canaries=False,
        is_production=True,
    )
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return httpx.Response(200, json=[])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        found = (await run_access_tests(config, client))["findings"]
    # The privilege check creates a privileged account, so it is never attempted on production.
    assert not any(f["test_id"] == "FK-MA002" for f in found)


@pytest.mark.asyncio
async def test_accounts_that_cannot_be_deleted_are_named():
    from engines.api_testing.proof import run_proof

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(401)
        body = json.loads(request.content)
        return httpx.Response(201, json={"id": "u7", "role": body.get("role", "customer")})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        session = IdentitySession(Identity("primary"), client)
        finding = (
            await run_proof(privilege_mass_assignment_proof("http://app.test/api/Users", creator=session))
        ).to_finding()
    assert "Please remove: u7 (fkx-" in finding["description"] and finding["evidence_bundle"]
