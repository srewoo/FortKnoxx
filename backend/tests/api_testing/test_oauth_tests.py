"""OAuth flow tests (task 4.5) against a fake authorization server with switchable flaws."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx
import pytest

from engines.api_testing.checks.oauth_common import OAuthFlowConfig, scrub
from engines.api_testing.checks.oauth_redirect import redirect_variants
from engines.api_testing.checks.oauth_tests import run_oauth_tests
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.proof import ProofResult
from engines.api_testing.recipes import AuthMaterial

REGISTERED = "https://app.test/cb"
AUTHZ = "https://idp.test/authorize"
TOKEN = "https://idp.test/token"


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class FakeAuthServer:
    """``redirect``: strict | loose | prefix | host_suffix. Other flaws are booleans."""

    def __init__(self, *, redirect="strict", no_pkce=False, plain_ok=False, implicit=False,
                 state_lax=False) -> None:
        self.redirect, self.no_pkce, self.plain_ok = redirect, no_pkce, plain_ok
        self.implicit, self.state_lax = implicit, state_lax
        self.codes: dict[str, dict] = {}
        self.used_states: set[str] = set()
        self.hosts: list[str] = []

    def _uri_ok(self, uri: str) -> bool:
        host = urlparse(uri).hostname or ""
        return {
            "strict": uri == REGISTERED,
            "loose": uri.startswith(("http://", "https://")),
            "prefix": uri.startswith(REGISTERED),
            "host_suffix": host == "app.test" or host.endswith(".app.test") or uri == REGISTERED,
        }[self.redirect]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.hosts.append(request.url.host)
        if request.url.path == "/token":
            return self._token(dict(parse_qsl(request.content.decode())))
        if "session=ok" not in request.headers.get("cookie", ""):
            return httpx.Response(302, headers={"location": "https://idp.test/login"})
        return self._authorize(dict(parse_qsl(request.url.query.decode())))

    def _authorize(self, q: dict[str, str]) -> httpx.Response:
        uri = q.get("redirect_uri", "")
        if q.get("client_id") != "client-1" or not self._uri_ok(uri):
            return httpx.Response(400, json={"error": "invalid_request"})
        state = q.get("state")
        if not self.state_lax and (state is None or state in self.used_states):
            return self._redirect(uri, {"error": "invalid_request"})
        if state:
            self.used_states.add(state)
        if q.get("response_type") == "token":
            if not self.implicit:
                return self._redirect(uri, {"error": "unsupported_response_type"})
            return httpx.Response(302, headers={"location": f"{uri}#{urlencode({'access_token': 'tok-abcdef123456', **self._st(state)})}"})
        method = q.get("code_challenge_method", "plain")
        if q.get("code_challenge") and method == "plain" and not (self.plain_ok or self.no_pkce):
            return self._redirect(uri, {"error": "invalid_request"})
        code = f"code-{len(self.codes)}-secretvalue"
        self.codes[code] = {"challenge": q.get("code_challenge"), "method": method}
        return self._redirect(uri, {"code": code, **self._st(state)})

    @staticmethod
    def _st(state: str | None) -> dict[str, str]:
        return {"state": state} if state else {}

    @staticmethod
    def _redirect(uri: str, params: dict[str, str]) -> httpx.Response:
        return httpx.Response(302, headers={"location": f"{uri}?{urlencode(params)}"})

    def _token(self, f: dict[str, str]) -> httpx.Response:
        grant = self.codes.pop(f.get("code", ""), None)
        if grant is None:
            return httpx.Response(400, json={"error": "invalid_grant"})
        if grant["challenge"] and not self.no_pkce:
            verifier = f.get("code_verifier")
            expected = _s256(verifier) if verifier and grant["method"] == "S256" else verifier
            if not verifier or expected != grant["challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json={"access_token": "at-abcdefghijkl", "token_type": "Bearer"})


def _run(server: FakeAuthServer) -> dict[str, ProofResult]:
    async def go() -> list[ProofResult]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(server), follow_redirects=False) as client:
            identity = Identity(name="alice", static_material=AuthMaterial(cookies={"session": "ok"}))
            cfg = OAuthFlowConfig(authorization_endpoint=AUTHZ, token_endpoint=TOKEN, client_id="client-1",
                                  redirect_uri=REGISTERED)
            return await run_oauth_tests(cfg, IdentitySession(identity, client))
    results = asyncio.run(go())
    return {f"{r.test.test_id}:{r.test.title.split('(')[-1].rstrip(')')}"
            if "(" in r.test.title else f"{r.test.test_id}:{r.test.title}": r for r in results}


def _confirmed(results: dict[str, ProofResult]) -> set[str]:
    return {k for k, r in results.items() if r.outcome == "confirmed"}


ALL_REDIRECT = {f"FK-OAUTH001:{v}" for v in redirect_variants(REGISTERED, "x")}


def test_should_confirm_every_redirect_variant_when_redirect_uri_is_not_validated():
    confirmed = _confirmed(_run(FakeAuthServer(redirect="loose")))
    assert confirmed >= ALL_REDIRECT


def test_should_confirm_only_prefix_and_traversal_when_server_matches_by_prefix():
    confirmed = {k for k in _confirmed(_run(FakeAuthServer(redirect="prefix"))) if k.startswith("FK-OAUTH001")}
    assert confirmed == {"FK-OAUTH001:prefix_suffix_char", "FK-OAUTH001:prefix_suffix_host",
                         "FK-OAUTH001:path_traversal"}


def test_should_confirm_subdomain_but_not_foreign_hosts_when_server_trusts_host_suffix():
    confirmed = _confirmed(_run(FakeAuthServer(redirect="host_suffix")))
    assert "FK-OAUTH001:parent_domain_subdomain" in confirmed
    assert not confirmed & {"FK-OAUTH001:external_host", "FK-OAUTH001:userinfo_trick"}


def test_should_confirm_pkce_downgrade_when_server_does_not_enforce_pkce():
    confirmed = _confirmed(_run(FakeAuthServer(no_pkce=True)))
    assert {"FK-OAUTH003:no_verifier", "FK-OAUTH003:plain_method"} <= confirmed


def test_should_confirm_plain_only_when_plain_is_accepted_but_verifier_is_enforced():
    confirmed = _confirmed(_run(FakeAuthServer(plain_ok=True)))
    assert "FK-OAUTH003:plain_method" in confirmed
    assert "FK-OAUTH003:no_verifier" not in confirmed


def test_should_confirm_implicit_flow_when_response_type_token_is_enabled():
    assert "FK-OAUTH004:OAuth implicit flow enabled" in _confirmed(_run(FakeAuthServer(implicit=True)))


def test_should_confirm_state_findings_as_low_when_state_is_optional_and_reusable():
    results = _run(FakeAuthServer(state_lax=True))
    titles = {r.test.title for r in results.values() if r.outcome == "confirmed" and r.test.test_id == "FK-OAUTH002"}
    assert len(titles) == 2
    assert all(r.test.severity == "low" for r in results.values() if r.test.test_id == "FK-OAUTH002")


def test_should_not_confirm_anything_when_server_is_strict():
    results = _run(FakeAuthServer())
    assert _confirmed(results) == set()
    assert all(r.outcome == "not_vulnerable" for r in results.values())


def test_should_mask_codes_and_tokens_and_never_contact_attacker_hosts():
    server = FakeAuthServer(redirect="loose", no_pkce=True, implicit=True)
    results = _run(server)
    blob = repr([r.to_finding_evidence() for r in results.values()])
    assert "secretvalue" not in blob and "tok-abcdef123456" not in blob and "at-abcdefghijkl" not in blob
    assert set(server.hosts) == {"idp.test"}


def test_should_report_invalid_oracle_when_control_garbage_uri_is_accepted_by_loose_server():
    results = _run(FakeAuthServer(redirect="loose"))
    evidence = results["FK-OAUTH001:external_host"].to_finding_evidence()
    labels = [c["label"] for c in evidence["chain"]]
    assert "control_garbage" in labels


def test_should_skip_when_session_is_not_authenticated():
    async def go() -> list[ProofResult]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(FakeAuthServer())) as client:
            cfg = OAuthFlowConfig(authorization_endpoint=AUTHZ, token_endpoint=TOKEN, client_id="client-1",
                                  redirect_uri=REGISTERED)
            anon = IdentitySession(identity_from_auth_config("anon", None), client)
            return await run_oauth_tests(cfg, anon)
    assert {r.outcome for r in asyncio.run(go())} == {"skipped"}


def test_should_reject_unknown_config_fields_and_non_http_urls():
    base = {"authorization_endpoint": AUTHZ, "token_endpoint": TOKEN, "client_id": "c", "redirect_uri": REGISTERED}
    with pytest.raises(ValueError):
        OAuthFlowConfig(**base, bogus=1)
    with pytest.raises(ValueError):
        OAuthFlowConfig(**{**base, "token_endpoint": "javascript:alert(1)"})


def test_should_scrub_credentials_from_urls_and_json():
    assert "secretvalue" not in scrub("https://x/cb?code=abc-secretvalue&state=s")
    assert "tok-abcdef123456" not in scrub('{"access_token": "tok-abcdef123456"}')
