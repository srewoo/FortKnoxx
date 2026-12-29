"""Sign-in through the fake provider: the happy path and every forged or replayed answer."""

from __future__ import annotations

import time

import pytest
from joserfc.jwk import RSAKey

from tests.identity.fake_idp import ISSUER
from tests.identity.support import BASE, signin_error


def _refused(world, browser, response, code: str) -> None:
    assert signin_error(response) == code
    assert response.headers["location"].startswith(f"{BASE}/?")
    assert browser.get("/api/auth/me").status_code == 401
    assert world.db.sessions.docs == []
    assert "auth.signin.refused" in world.actions()


def test_should_sign_in_and_name_the_person(world):
    browser = world.browser()
    response = world.finish(browser, world.start(browser, "/repository/repo-3?tab=1"))
    assert response.status_code == 303
    assert response.headers["location"] == f"{BASE}/repository/repo-3?tab=1"
    cookie = next(c for c in response.headers.get_list("set-cookie") if c.startswith("__Host-fk_session="))
    for flag in ("httponly", "secure", "samesite=strict", "path=/"):
        assert flag in cookie.lower()
    me = browser.get("/api/auth/me")
    assert me.headers["cache-control"] == "no-store"
    body = me.json()
    assert (body["role"], body["tenant_id"], body["kind"], body["auth_method"]) == (
        "admin",
        "default",
        "user",
        "sso",
    )
    assert body["user"]["email"] == "alice@acme.test" and body["csrf_token"] and body["mfa"] == "not_checked"
    value = cookie.split(";")[0].split("=", 1)[1]
    assert value not in str(world.db.sessions.docs)  # only its hash is stored
    signed_in = next(r for r in world.db.audit_log.docs if r["action"] == "auth.signin.succeeded")
    assert signed_in["actor_id"] == body["user"]["id"] and signed_in["actor_kind"] == "user"


def test_should_place_a_user_in_the_tenant_the_role_map_names(world):
    browser = world.sign_in(groups=["acme-devs"])
    body = browser.get("/api/auth/me").json()
    assert (body["tenant_id"], body["role"], body["repo_ids"]) == ("acme", "developer", [])


def test_should_send_the_pkce_verifier_and_nonce_only_through_the_server(world):
    browser = world.browser()
    response = browser.get("/api/auth/oidc/login")
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("fk_oidc_tx=") and "path=/api/auth/oidc" in cookie.lower()
    world.finish(browser, world.idp.authorize(response.headers["location"]))
    assert world.idp.token_requests[0]["code_verifier"] not in response.headers["location"]


@pytest.mark.parametrize(
    "override",
    [
        {"iss": "https://evil.test"},
        {"iss": None},
        {"aud": "another-client"},
        {"aud": None},
        {"nonce": "not-the-one"},
        {"nonce": None},
        {"exp": int(time.time()) - 3600},
        {"exp": None},
        {"sub": None},
    ],
    ids=lambda o: "-".join(f"{k}={v}" for k, v in o.items())[:30],
)
def test_should_refuse_a_wrong_claim(world, override):
    world.idp.override = override
    browser = world.browser()
    _refused(world, browser, world.finish(browser, world.start(browser)), "invalid_token")


@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_should_refuse_a_weak_algorithm_even_when_the_provider_advertises_it(world, alg):
    world.idp.alg, world.idp.advertised = alg, ["none", "HS256", "RS256"]
    browser = world.browser()
    _refused(world, browser, world.finish(browser, world.start(browser)), "invalid_token")


def test_should_refuse_a_signature_by_an_unpublished_key(world):
    world.idp.signing_key = RSAKey.generate_key(2048, {"kid": "k1"}, private=True)
    browser = world.browser()
    _refused(world, browser, world.finish(browser, world.start(browser)), "invalid_token")


def test_should_refuse_a_response_without_an_id_token(world):
    world.idp.omit_id_token = True
    browser = world.browser()
    _refused(world, browser, world.finish(browser, world.start(browser)), "invalid_token")


def test_should_refuse_an_unknown_state(world):
    browser = world.browser()
    callback = world.start(browser).replace("state=", "state=x")
    _refused(world, browser, world.finish(browser, callback), "state_mismatch")


def test_should_refuse_a_callback_in_a_browser_that_did_not_start_it(world):
    """Login CSRF: the attacker's finished sign-in must not sign the victim in."""
    attacker, victim = world.browser(), world.browser()
    callback = world.start(attacker)
    world.start(victim)
    _refused(world, victim, world.finish(victim, callback), "state_mismatch")


def test_should_refuse_a_replayed_callback(world):
    browser = world.browser()
    callback = world.start(browser)
    cookie = browser.cookies.get("fk_oidc_tx")
    assert signin_error(world.finish(browser, callback)) is None
    replay = world.browser()
    replay.cookies.set("fk_oidc_tx", cookie, domain="fortknoxx.test", path="/api/auth/oidc")
    assert signin_error(world.finish(replay, callback)) == "state_mismatch"
    assert len(world.db.sessions.docs) == 1


def test_should_report_a_provider_that_says_no(world):
    browser = world.browser()
    world.start(browser)
    response = browser.get("/api/auth/oidc/callback?error=access_denied&error_description=%3Cscript%3E")
    assert "script" not in response.headers["location"]
    _refused(world, browser, response, "provider_refused")


def test_should_never_use_a_presented_session_id_and_revoke_the_old_one(world):
    """Session fixation: the id after sign-in is new, and the one before stops working."""
    browser = world.sign_in()
    old = browser.cookies.get("__Host-fk_session")
    world.sign_in(browser)
    new = browser.cookies.get("__Host-fk_session")
    assert new != old
    stale = world.browser()
    stale.cookies.set("__Host-fk_session", old, domain="fortknoxx.test", path="/")
    assert stale.get("/api/auth/me").status_code == 401
    planted = world.browser()
    planted.cookies.set("__Host-fk_session", "attacker-chosen-value", domain="fortknoxx.test", path="/")
    response = world.finish(planted, world.start(planted))
    issued = next(c for c in response.headers.get_list("set-cookie") if c.startswith("__Host-fk_session="))
    assert "attacker-chosen-value" not in issued
    attacker = world.browser()
    assert (
        attacker.get(
            "/api/auth/me", headers={"Cookie": "__Host-fk_session=attacker-chosen-value"}
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    "target",
    ["https://evil.example/", "//evil.example", "/\\evil.example", "evil.example", "/a\r\nSet-Cookie: x=1",
     "/%2F%2Fevil.example/..//", "javascript:alert(1)", "/ok@evil.example"],
)  # fmt: skip
def test_should_not_redirect_away_after_sign_in(world, target):
    browser = world.browser()
    location = world.finish(browser, world.start(browser, target)).headers["location"]
    assert location.startswith(f"{BASE}/") and not location.startswith(f"{BASE}//")
    assert "\r" not in location and "\n" not in location


def test_should_report_an_unreachable_provider_without_blocking_token_sign_in(world):
    world.idp.down = True
    browser = world.browser()
    assert browser.get("/api/auth/oidc/login").status_code == 503
    config = browser.get("/api/auth/config").json()
    assert (
        config["sso"] == {"enabled": True, "name": "SSO", "status": "unreachable"} and config["token_login"]
    )
    from tests.identity.support import ENV_ADMIN

    assert browser.post("/api/auth/session", json={"token": ENV_ADMIN}).status_code == 204


@pytest.mark.parametrize(
    "metadata",
    [
        {"issuer": "https://evil.test"},
        {"token_endpoint": "http://idp.test/token"},
        {"jwks_uri": "http://idp.test/jwks"},
        {"id_token_signing_alg_values_supported": ["none", "HS256"]},
    ],
    ids=["issuer", "token-http", "jwks-http", "no-safe-alg"],
)
def test_should_refuse_a_bad_discovery_document(world, metadata):
    world.idp.metadata_override = metadata
    assert world.browser().get("/api/auth/oidc/login").status_code == 503


def test_should_not_let_the_discovery_document_change_the_http_client(world):
    world.idp.metadata_override = {"verify": False, "client_secret": "attacker", "issuer": ISSUER}
    from server import app

    browser = world.sign_in()
    assert browser.get("/api/auth/me").status_code == 200
    assert "verify" not in app.state.sso.client.app.server_metadata
