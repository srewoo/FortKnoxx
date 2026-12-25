"""Phase 3 access runner end-to-end against the fake app (tasks 3.1–3.4)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.context import ContextEngine
from engines.api_testing.http import build_client
from engines.api_testing.egress import EgressPolicy
from tests.api_testing.fake_app import FakeApp

A = {"bearer_token": "tA", "user_id": "1"}
B = {"bearer_token": "tB", "user_id": "2"}
ROUTES = [("GET", "/api/Notes"), ("GET", "/api/Notes/{id}"), ("POST", "/api/Notes"), ("PUT", "/api/Notes/{id}"),
          ("DELETE", "/api/Notes/{id}")]


def _client(app: FakeApp) -> httpx.AsyncClient:
    policy = EgressPolicy(scan_id="s", allowed_hosts={"app.test"}, resolver=lambda h, p: ["93.184.216.34"],
                          rate_per_s=10000, burst=10000)
    return build_client(policy, inner=httpx.MockTransport(app))


def _run(app: FakeApp, **cfg_kw):
    async def go():
        # Seed one note per user so the context engine learns ownership.
        async with _client(app) as client:
            for tok in ("tA", "tB"):
                await client.post("https://app.test/api/Notes", json={"comment": "x"},
                                  headers={"Authorization": f"Bearer {tok}"})
            cfg = AccessRunConfig(base_url="https://app.test", routes=ROUTES, primary_auth=A,
                                  secondary_auth=B, **cfg_kw)
            return await run_access_tests(cfg, client)
    return asyncio.run(go())


def test_should_confirm_bola_read_on_vulnerable_app():
    result = _run(FakeApp("bola_read"))
    confirmed = [f for f in result["findings"] if f["proof_outcome"] == "confirmed"]
    assert any(f["test_id"] in ("FK-BL001", "FK-BL011") for f in confirmed)


def test_should_find_nothing_confirmed_on_safe_app():
    result = _run(FakeApp())
    assert result["summary"]["confirmed"] == 0


def test_should_confirm_cross_user_write_and_clean_up():
    app = FakeApp("bola_write")
    result = _run(app)
    assert any(f["test_id"] == "FK-BL005" and f["proof_outcome"] == "confirmed" for f in result["findings"])
    assert result["summary"]["canary_cleanup_failed"] == 0
    assert result["summary"]["canary_survivors"] == []


def test_should_confirm_mass_assignment():
    result = _run(FakeApp("mass_assignment"))
    assert any(f["test_id"] == "FK-MA001" and f["proof_outcome"] == "confirmed" for f in result["findings"])


def test_should_catch_leak_via_canary_through_an_untargeted_endpoint():
    # A search endpoint returns everyone's notes: no BL test targets it, the canary does.
    class SearchApp(FakeApp):
        def __call__(self, request):
            if request.url.path == "/api/search":
                return httpx.Response(200, json={"data": list(self.notes.values())})
            return super().__call__(request)

    app = SearchApp()
    routes = [*ROUTES, ("GET", "/api/search")]

    async def go():
        async with _client(app) as client:
            from engines.api_testing.http import add_observer
            from engines.api_testing import canary as canary_mod
            from engines.api_testing.identities import IdentitySession, identity_from_auth_config, Exchange
            reg = canary_mod.CanaryRegistry()
            add_observer(client, reg)
            a = IdentitySession(identity_from_auth_config("primary", A), client)
            b = IdentitySession(identity_from_auth_config("secondary", B), client)
            await canary_mod.seed(reg, a, "https://app.test/api/Notes")
            # B reads the shared search endpoint; A's canary comes back.
            from engines.api_testing.ledger import attack_context
            with attack_context("info_exposure", "secondary"):
                await b.send(Exchange("GET", "https://app.test/api/search"))
            return reg.findings()

    findings = asyncio.run(go())
    assert any(f["test_id"] == "FK-BL012" for f in findings)


def test_should_not_seed_canaries_on_production():
    app = FakeApp("bola_write")
    before = dict(app.notes)
    _run(app, is_production=True)
    # No canary objects were created beyond the two seeded by the test harness itself.
    assert all("fkx-" not in str(n) for n in app.notes.values())


def test_context_engine_learns_ownership_with_two_identities():
    engine = ContextEngine()
    engine.add_self("alice", "1")
    engine.add_self("bob", "2")
    engine.observe("alice", "POST", "/api/Notes", "/api/Notes", 201,
                   '{"data": {"id": "10", "UserId": "1"}}')
    engine.observe("alice", "GET", "/api/Notes/{id}", "/api/Notes/10", 200,
                   '{"data": {"id": "10", "UserId": "1"}}')
    engine.finalize()
    owned = engine.owned("alice")
    assert len(owned) == 1 and owned[0].rid == "10" and owned[0].basis == "created_by"


def test_should_flag_a_removed_ownership_check_as_widened_access():
    """Task 3.4 acceptance: same routes, one ownership check removed."""
    from services.access_matrix import build_cells, diff_cells

    approved = build_cells(_run(FakeApp())["observations"])
    assert approved["GET /api/Notes/{id}"]["other_user"] == "denied"
    after = build_cells(_run(FakeApp("bola_read"))["observations"])
    widened = diff_cells(approved, after)["widened"]
    assert ("GET /api/Notes/{id}", "other_user") in {(c["endpoint"], c["role"]) for c in widened}
