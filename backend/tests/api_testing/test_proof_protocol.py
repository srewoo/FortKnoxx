"""Proof protocol, proofs and probe retrofit (PRD Part II task 2.2)."""

from __future__ import annotations

import asyncio
import re

import httpx
import pytest

from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.probe_confirm import confirm_probe_findings
from engines.api_testing.proof import (
    ProofTest,
    Run,
    Verdict,
    is_real_success,
    run_proof,
    signature_oracle,
    timing_oracle,
)
from engines.api_testing.proofs_owner import forged_owner_proof
from engines.api_testing.proofs_read import cross_user_read_proof, unauthenticated_read_proof
from engines.api_testing.proofs_write import (
    cross_user_delete_proof,
    cross_user_update_proof,
)
from tests.api_testing.fake_app import FakeApp

BASE = "https://app.test"
A = {"bearer_token": "tA", "user_id": "1"}
B = {"bearer_token": "tB", "user_id": "2"}


def _phase(ok=True, passed=None):
    async def fn():
        return Run([], ok=ok, verdict=None if passed is None else Verdict(passed, "marker"))
    return fn


def _test(**kw) -> ProofTest:
    base = {"test_id": "FK-T", "title": "t", "cwe": "CWE-1", "severity": "high", "target": "/x",
                "baseline": _phase(), "control": _phase(passed=False), "attack": _phase(passed=True)}
    base.update(kw)
    return ProofTest(**base)


@pytest.mark.parametrize(("kw", "outcome"), [
    ({}, "confirmed"),
    ({"baseline": _phase(ok=False)}, "skipped"),
    ({"control": _phase(passed=True)}, "informational"),  # oracle passes on anything → rejected
    ({"attack": _phase(passed=False)}, "not_vulnerable"),
])
def test_should_decide_outcome_from_baseline_control_and_attack(kw, outcome):
    result = asyncio.run(run_proof(_test(**kw)))
    assert result.outcome == outcome
    if outcome == "informational":
        assert result.reason.startswith("invalid_oracle")


def test_should_call_flaky_attack_likely_and_keep_it_off_the_main_list():
    passes = iter([True, False])

    async def attack():
        return Run([], verdict=Verdict(next(passes), "marker"))

    result = asyncio.run(run_proof(_test(attack=attack)))
    finding = result.to_finding()
    assert result.outcome == "likely" and finding["triage_tier"] == "needs_review"
    assert finding["runtime_verified"] is False and finding["severity"] == "info"


def test_should_always_run_cleanup():
    cleaned = []

    async def cleanup():
        cleaned.append(1)

    async def boom():
        raise RuntimeError("x")

    with pytest.raises(RuntimeError):
        asyncio.run(run_proof(_test(attack=boom, cleanup=cleanup)))
    assert cleaned == [1]


def test_should_never_treat_200_error_envelope_as_success():
    assert not is_real_success(httpx.Response(200, json={"error": "forbidden"}))
    assert not is_real_success(httpx.Response(200, json={"success": False}))
    assert not is_real_success(httpx.Response(200, text="Access denied"))
    assert is_real_success(httpx.Response(200, json={"data": {"id": 1}}))


def test_timing_and_signature_oracles():
    assert timing_oracle([0.1, 0.11, 0.12], [0.5, 0.6]).passed
    assert not timing_oracle([0.1, 0.11, 0.12], [0.5, 0.2]).passed
    assert signature_oracle(httpx.Response(200, text="SQL syntax error near"), re.compile("SQL syntax")).passed


# ---- proofs against the fake app ---------------------------------------------

def _sessions(client):
    return (IdentitySession(identity_from_auth_config("primary", A), client),
            IdentitySession(identity_from_auth_config("secondary", B), client),
            IdentitySession(Identity("anonymous", role="anonymous"), client))


def _run_with(app: FakeApp, build) -> str:
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
            a, b, anon = _sessions(client)
            note = (await a.client.post(f"{BASE}/api/Notes", json={"t": 1}, headers={"Authorization": "Bearer tA"}))
            nid = note.json()["data"]["id"]
            return (await run_proof(build(a, b, anon, nid))).outcome
    return asyncio.run(go())


def _read(a, b, anon, nid):
    return cross_user_read_proof(f"{BASE}/api/Notes/{nid}", owner=a, attacker=b, anon=anon, owner_id="1",
                                 attacker_id="2")


def _unauth(a, b, anon, nid):
    return unauthenticated_read_proof(f"{BASE}/api/Notes/{nid}", owner=a, anon=anon, base_url=BASE, owner_id="1")


def _update(a, b, anon, nid):
    return cross_user_update_proof(f"{BASE}/api/Notes", owner=a, attacker=b)


def _delete(a, b, anon, nid):
    return cross_user_delete_proof(f"{BASE}/api/Notes", owner=a, attacker=b)


def _forge(a, b, anon, nid):
    return forged_owner_proof(f"{BASE}/api/Notes", owner=a, attacker=b, owner_id="1")


@pytest.mark.parametrize(("build", "flaw"), [(_read, "bola_read"), (_unauth, "unauth"), (_update, "bola_write"),
                                             (_delete, "bola_delete"), (_forge, "mass_assignment")])
def test_should_confirm_on_vulnerable_app_and_not_on_safe_app(build, flaw):
    assert _run_with(FakeApp(flaw), build) == "confirmed"
    assert _run_with(FakeApp(), build) in {"not_vulnerable", "skipped"}


def test_should_not_confirm_write_that_returns_200_but_changes_nothing():
    """The old probe called any 2xx a finding; read-back as the owner says otherwise."""
    assert _run_with(FakeApp("fake_write"), _update) == "not_vulnerable"


def test_should_not_confirm_when_denials_are_200_error_envelopes():
    assert _run_with(FakeApp(error_200=True), _read) in {"not_vulnerable", "skipped"}


def test_should_reject_unauth_oracle_against_spa_catch_all():
    assert _run_with(FakeApp(spa=True), _unauth) in {"not_vulnerable", "skipped"}


def test_should_clean_up_every_created_object():
    app = FakeApp("bola_write")
    _run_with(app, _update)
    assert list(app.notes) == ["1"]  # only the note the test itself made before the proof


# ---- probe retrofit ------------------------------------------------------------

def _confirm(app: FakeApp, findings):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
            await client.post(f"{BASE}/api/Notes", json={"t": 1}, headers={"Authorization": "Bearer tA"})
            return await confirm_probe_findings(findings, client, A, B)
    return asyncio.run(go())


def _probe_finding(kind: str) -> dict:
    replay = {"kind": kind, "url": f"{BASE}/api/Notes/1", "collection_url": f"{BASE}/api/Notes",
              "owner_id": "1", "attacker": "secondary", "attacker_id": "2", "base_url": BASE,
              "template": "/api/Notes/{id}"}
    return {"title": "probe", "severity": "high", "runtime_verified": True, "replay": replay}


def test_should_keep_probe_finding_when_proof_confirms():
    (out,) = _confirm(FakeApp("bola_read"), [_probe_finding("bola_read")])
    assert out["proof_outcome"] == "confirmed" and out["runtime_verified"] is True
    assert "replay" not in out and out["evidence_bundle"]["reproduce"].startswith("curl")
    assert "tB" not in str(out["evidence_bundle"])  # tokens masked


def test_should_downgrade_probe_finding_the_proof_cannot_confirm():
    (out,) = _confirm(FakeApp("fake_write"), [_probe_finding("bola_update")])
    assert out["triage_tier"] == "needs_review" and out["runtime_verified"] is False


def test_should_pass_through_findings_without_replay():
    finding = {"title": "declared", "severity": "high"}
    assert _confirm(FakeApp(), [finding]) == [finding]
