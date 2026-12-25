"""FK-BL013: a value that should be refused (a negative quantity, a zero rating) is stored."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.checks.value_tampering import value_tampering_proof
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.proof import run_proof
from tests.api_testing.listing_app import listing_app


def _cart(*, validate: bool, ignores_field: bool = False):
    """A cart. ``validate`` refuses a negative quantity; ``ignores_field`` never stores one."""

    def create(body: dict, rid: str) -> dict:
        quantity = body.get("quantity")
        if validate and isinstance(quantity, int | float) and quantity < 1:
            return {"error": "quantity must be at least 1"}
        return {"id": rid} if ignores_field else {"id": rid, "quantity": quantity}

    return httpx.MockTransport(listing_app(create))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("app", "outcome"),
    [
        (_cart(validate=False), "likely"),  # stores a negative quantity: a lead for a person to judge
        (_cart(validate=True), "not_vulnerable"),  # refuses it
        (_cart(validate=False, ignores_field=True), "not_vulnerable"),  # never stores the field, so no proof
    ],
)
async def test_value_tampering(app, outcome):
    async with httpx.AsyncClient(transport=app) as client:
        session = IdentitySession(Identity("primary"), client)
        result = await run_proof(value_tampering_proof("http://app.test/api/BasketItems", creator=session))
    assert result.outcome == outcome
    if outcome == "likely":
        finding = result.to_finding()
        assert finding["triage_tier"] == "needs_review" and finding["severity"] == "info"
        assert finding["cwe"] == "CWE-20"


@pytest.mark.asyncio
async def test_it_runs_in_the_access_suite_and_is_never_confirmed():
    listing = listing_app(lambda body, rid: {"id": rid, "amount": body.get("amount")})

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/me":  # what shows the test users are signed in
            return httpx.Response(200 if "Authorization" in request.headers else 401, json={})
        return listing(request)

    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("POST", "/api/Orders"), ("PUT", "/api/Orders/{id}"), ("DELETE", "/api/Orders/{id}")],
        primary_auth={"bearer_token": "a"},
        secondary_auth={"bearer_token": "b"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        found = (await run_access_tests(config, client))["findings"]
    tampering = [f for f in found if f["test_id"] == "FK-BL013"]
    assert tampering and all(f["proof_outcome"] != "confirmed" for f in tampering)
    assert all(f["triage_tier"] == "needs_review" for f in tampering)


@pytest.mark.asyncio
async def test_not_attempted_on_production():
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("POST", "/api/Orders"), ("PUT", "/api/Orders/{id}")],
        primary_auth={"bearer_token": "a"},
        secondary_auth={"bearer_token": "b"},
        seed_canaries=False,
        is_production=True,
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[]))
    ) as client:
        found = (await run_access_tests(config, client))["findings"]
    assert not [f for f in found if f["test_id"] == "FK-BL013"]
