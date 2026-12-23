"""Findings that were not proven must not read as if they were."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from engines.api_testing.probe_confirm import _apply
from engines.api_testing.proof import ProofResult, ProofTest, run_proof
from engines.api_testing.proofs_write import cross_user_update_proof
from engines.api_testing.scan_support import protected_candidates
from engines.specialized.jwt_probe import crack_hs256, forge_hs256


async def _phase():  # never run here
    raise AssertionError


def _result(outcome: str, reason: str, passes: int = 0) -> ProofResult:
    test = ProofTest(
        "FK-BL010", "t", "CWE-285", "high", "/admin", _phase, _phase, _phase, description="The claim."
    )
    return ProofResult(test, outcome, reason, [], passes)


def test_should_state_a_confirmed_claim_as_it_is():
    assert (
        _result("confirmed", "oracle passed 2/2, control failed", 2).to_finding()["description"]
        == "The claim."
    )


def test_should_say_when_the_control_passed_too():
    finding = _result("informational", "invalid_oracle: oracle passed on the negative control").to_finding()
    assert finding["description"].startswith("Not proven: a request that should have been refused")
    assert finding["description"].endswith("The claim.") and finding["severity"] == "info"


def test_should_say_when_only_some_attempts_passed():
    assert (
        _result("likely", "oracle passed 1/2", 1)
        .to_finding()["description"]
        .startswith("Not proven: seen in 1 of 2")
    )


def test_should_downgrade_a_probe_finding_the_proof_refuted():
    probe = {
        "title": "x",
        "severity": "high",
        "description": "User 2 overwrote resource 7.",
        "replay": {"kind": "k"},
    }
    out = _apply(probe, _result("not_vulnerable", "oracle never passed"))
    assert out["severity"] == "info" and out["triage_tier"] == "needs_review" and "replay" not in out
    assert (
        out["description"].startswith("Not confirmed:")
        and "User 2 overwrote resource 7." in out["description"]
    )


def test_should_find_a_placeholder_signing_secret():
    token = forge_hs256("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.x", "random")
    assert crack_hs256(token) == "random"
    assert crack_hs256(forge_hs256(token, "f3b1c9-a-long-random-value-7d2e")) is None


@pytest.mark.asyncio
async def test_should_offer_known_routes_to_the_token_checks(monkeypatch):
    async def known(_db, _repo):
        return [("GET", "/me"), ("GET", "/books/{id}"), ("POST", "/login"), ("GET", "/logout"), ("GET", "/a")]

    monkeypatch.setattr("engines.api_testing.scan_support.known_routes", known)
    assert await protected_candidates(None, "r", ["/found"]) == ["/found", "/a", "/me"]


@pytest.mark.asyncio
async def test_should_read_the_owners_list_when_the_item_page_is_broken():
    """The edit is real even if the application cannot show the single object afterwards."""
    items: dict[str, dict] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        who = request.headers.get("Authorization", "")
        if request.method == "POST":
            rid = str(len(items) + 1)
            items[rid] = {"id": int(rid), "owner": who, **json.loads(request.content)}
            return httpx.Response(201, json={"data": items[rid]})
        rid = request.url.path.rsplit("/", 1)[1]
        if request.method == "PUT":
            items[rid].update(json.loads(request.content))
            return httpx.Response(200, json={"data": items[rid]})
        if request.method == "DELETE":
            return httpx.Response(204 if items.pop(rid, None) else 404)
        if rid == "things":
            return httpx.Response(200, json={"data": list(items.values())})
        return httpx.Response(500, json={"message": "internal error"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        a = IdentitySession(identity_from_auth_config("primary", {"bearer_token": "a"}), client)
        b = IdentitySession(identity_from_auth_config("secondary", {"bearer_token": "b"}), client)
        result = await run_proof(cross_user_update_proof("http://app.test/things", owner=a, attacker=b))
    assert result.outcome == "confirmed" and not items


@pytest.mark.asyncio
async def test_should_name_what_the_application_would_not_delete():
    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, json={"id": 9})
        return httpx.Response(403 if request.method == "DELETE" else 404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        a = IdentitySession(identity_from_auth_config("primary", {"bearer_token": "a"}), client)
        b = IdentitySession(identity_from_auth_config("secondary", {"bearer_token": "b"}), client)
        test = cross_user_update_proof("http://app.test/things", owner=a, attacker=b)
        await run_proof(test)
    assert test.left_data and "Please remove: http://app.test/things/9" in test.description


def test_should_keep_anti_forgery_tokens_out_of_stored_pages():
    from engines.api_testing.evidence import record
    from engines.api_testing.identities import Exchange

    page = (
        '<meta name="csrf-token" content="SECRET1"><form><input type="hidden" name="authenticity_token" value="SECRET2">'
        '<input value="SECRET3" name="_csrf"><input name="city" value="Oslo"></form>'
    )
    step = record("baseline", "primary", Exchange("GET", "http://app.test/p"), httpx.Response(200, text=page))
    assert "SECRET" not in step.body_excerpt and 'value="Oslo"' in step.body_excerpt
    plain = record(
        "baseline", "primary", Exchange("GET", "http://app.test/p"), httpx.Response(200, json={"a": 1})
    )
    assert plain.body_excerpt == '{"a":1}'
