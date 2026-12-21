"""Auth-bypass checks: relabeling and post-logout replay (task 3.5)."""

from __future__ import annotations

import asyncio

import httpx

from engines.api_testing.checks.auth_bypass import (
    build_auth_bypass_tests,
    post_logout_replay_test,
    relabel_jwt_findings,
)
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.proof import run_proof

BASE = "https://app.test"


def test_should_relabel_jwt_probe_findings_with_stable_ids():
    findings = [{"title": "JWT Signature Not Verified (alg=none)"}, {"title": "JWT Weak Signing Key"},
                {"title": "Something else"}]
    relabel_jwt_findings(findings)
    assert findings[0]["test_id"] == "FK-AB002" and findings[0]["rule_id"] == "FK-AB002"
    assert findings[1]["test_id"] == "FK-AB003"
    assert "test_id" not in findings[2]


class _LogoutApp:
    """Protected resource at /me; /logout optionally invalidates the token."""

    def __init__(self, *, invalidates: bool) -> None:
        self.invalidates = invalidates
        self.revoked: set[str] = set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers.get("Authorization", "")
        if request.url.path == "/logout":
            if self.invalidates and token:
                self.revoked.add(token)
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/me":
            if not token or token in self.revoked:
                return httpx.Response(401, json={"error": "unauthorized"})
            return httpx.Response(200, json={"data": {"id": "1"}})
        return httpx.Response(404)


def _run(app: _LogoutApp) -> str:
    policy = EgressPolicy(scan_id="s", allowed_hosts={"app.test"}, resolver=lambda h, p: ["93.184.216.34"],
                          rate_per_s=10000, burst=10000)

    async def go():
        async with build_client(policy, inner=httpx.MockTransport(app)) as client:
            session = IdentitySession(identity_from_auth_config("alice", {"bearer_token": "tA"}), client)
            anon = IdentitySession(Identity("anonymous", role="anonymous"), client)
            test = post_logout_replay_test(f"{BASE}/me", f"{BASE}/logout", session, anon)
            return (await run_proof(test)).outcome

    return asyncio.run(go())


def test_should_confirm_when_token_survives_logout():
    assert _run(_LogoutApp(invalidates=False)) == "confirmed"


def test_should_not_confirm_when_logout_invalidates_the_token():
    assert _run(_LogoutApp(invalidates=True)) == "not_vulnerable"


def test_should_build_no_tests_without_a_logout_endpoint():
    session = IdentitySession(Identity("a"), None)
    anon = IdentitySession(Identity("anonymous", role="anonymous"), None)
    assert build_auth_bypass_tests(f"{BASE}/me", None, session, anon) == []
    assert len(build_auth_bypass_tests(f"{BASE}/me", f"{BASE}/logout", session, anon)) == 1
