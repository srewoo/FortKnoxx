"""Who gets which role and tenant, and who gets none."""

from __future__ import annotations

import pytest

from auth.oidc import load_settings
from auth.oidc.claims import decide
from tests.identity.support import signin_error, sso_env

ME = "/api/auth/me"


def _attempt(world, **claims):
    world.idp.claims.update(claims)
    browser = world.browser()
    return browser, signin_error(world.finish(browser, world.start(browser)))


@pytest.mark.parametrize(
    ("claims", "code"),
    [
        ({"groups": ["nobody"]}, "no_role"),
        ({"groups": []}, "no_role"),
        ({"groups": ["appsec", "acme-admins"]}, "multiple_tenants"),
        ({"groups": ["ghost"]}, "no_role"),
        ({"groups": None, "_claim_names": {"groups": "src1"}}, "group_overage"),
    ],
    ids=["unmapped", "empty", "two-tenants", "unknown-tenant", "overage"],
)
def test_should_refuse_without_a_clear_role(world, claims, code):
    browser, error = _attempt(world, **claims)
    assert error == code and browser.get(ME).status_code == 401 and world.db.sessions.docs == []


def test_should_take_the_highest_role_of_one_tenant_and_read_a_dotted_claim():
    env = sso_env(OIDC_ROLE_CLAIM="realm_access.roles")
    decision = decide({"sub": "a", "realm_access": {"roles": ["devs", "leads"]}}, load_settings(env), None)
    assert (decision.role.value, decision.tenant_id, decision.role_source) == (
        "security_lead",
        "default",
        "idp",
    )
    assert decide({"sub": "a", "realm_access": "devs"}, load_settings(env), None).role is None


def test_should_revoke_sessions_and_tokens_access_when_the_group_is_taken_away(world):
    browser = world.sign_in()
    _, error = _attempt(world, groups=[])
    assert error == "no_role" and browser.get(ME).status_code == 401
    assert world.user("alice")["role"] is None


def test_should_keep_a_bootstrap_admin_across_sign_ins_whatever_the_map_says(world):
    world.configure(OIDC_BOOTSTRAP_ADMINS="sub:alice")
    for _ in range(2):
        browser = world.sign_in(groups=["nobody"])
        assert browser.get(ME).json()["role"] == "admin"
    assert world.actions().count("user.bootstrap_admin") >= 1


@pytest.mark.parametrize("verified", [False, None, "false"])
def test_should_not_bootstrap_from_an_unverified_email(world, verified):
    world.configure(OIDC_BOOTSTRAP_ADMINS="email:alice@acme.test")
    _, error = _attempt(world, groups=[], email_verified=verified)
    assert error == "no_role"


def test_should_never_match_a_person_by_email(world):
    first = world.sign_in().get(ME).json()["user"]["id"]
    second = world.sign_in(sub="mallory").get(ME).json()["user"]["id"]  # same e-mail
    assert first != second


def test_should_refuse_a_disabled_user_before_changing_anything(world):
    world.sign_in()
    world.db.users.docs[0]["disabled_at"] = "2026-12-01"
    before = dict(world.db.users.docs[0])
    _, error = _attempt(world, groups=["devs"], name="Changed")
    assert error == "disabled" and world.db.users.docs[0] == before


def test_should_leave_roles_to_an_admin_when_there_is_no_map(world):
    world.configure(OIDC_ROLE_MAP="", OIDC_BOOTSTRAP_ADMINS="sub:root")
    _, error = _attempt(world, sub="carol", groups=["appsec"])
    assert error == "no_role"
    admin = world.sign_in(sub="root")
    carol = world.user("carol")["_id"]
    assert (
        admin.patch(f"/api/users/{carol}", json={"role": "developer", "repo_ids": ["repo-3"]}).status_code
        == 200
    )
    browser = world.sign_in(sub="carol")
    assert (browser.get(ME).json()["role"], browser.get(ME).json()["repo_ids"]) == ("developer", ["repo-3"])


@pytest.mark.parametrize(
    "bad",
    [
        {"OIDC_REDIRECT_URI": ""},
        {"OIDC_REDIRECT_URI": "https://fortknoxx.test/elsewhere"},
        {"OIDC_ISSUER": "http://idp.test"},
        {"OIDC_CLIENT_ID": ""},
        {"OIDC_CLIENT_SECRET": ""},
        {"OIDC_SCOPES": "email"},
        {"PUBLIC_URL": ""},
        {"PUBLIC_URL": "http://fortknoxx.test"},
        {"INSECURE_COOKIES": "true"},
        {"AUTH_DISABLED": "true"},
        {"OIDC_REQUIRE_MFA": "yes"},
        {"OIDC_REQUIRE_MFA": "acr"},
        {"OIDC_ROLE_MAP": '[{"value": "x", "role": "root"}]'},
        {"OIDC_ROLE_MAP": "not json"},
        {"OIDC_BOOTSTRAP_ADMINS": "alice"},
        {"ENV_TOKENS": "off"},
        {"UI_TOKEN_LOGIN": "no thanks"},
    ],
    ids=lambda bad: "-".join(f"{k}={v}" for k, v in bad.items())[:40],
)
def test_should_stop_the_start_on_a_bad_setting(bad):
    with pytest.raises(ValueError, match="FORTKNOXX_|ENCRYPTION"):
        load_settings(sso_env(**bad))


def test_should_need_the_master_key_and_the_experimental_switch():
    for name in ("ENCRYPTION_MASTER_KEY", "FORTKNOXX_EXPERIMENTAL"):
        env = sso_env()
        del env[name]
        with pytest.raises(ValueError, match=name):
            load_settings(env)


def test_should_be_off_when_nothing_is_set_and_refuse_to_lock_everyone_out():
    assert load_settings({}) is None
    with pytest.raises(ValueError, match="FORTKNOXX_ENV_TOKENS"):
        load_settings({"FORTKNOXX_ENV_TOKENS": "disabled"})


@pytest.mark.parametrize(
    ("extra", "admin", "ok"),
    [
        ({"OIDC_ROLE_MAP": ""}, False, False),
        ({"OIDC_ROLE_MAP": ""}, True, True),
        ({"ENV_TOKENS": "disabled"}, False, False),
        ({"ENV_TOKENS": "disabled"}, True, True),
        ({"ENV_TOKENS": "disabled", "OIDC_BOOTSTRAP_ADMINS": "sub:a"}, False, True),
        ({}, False, True),
    ],
)
@pytest.mark.asyncio
async def test_should_check_at_startup_that_somebody_can_administer(monkeypatch, extra, admin, ok):
    from services.users import check_startup
    from tests.api.memdb import MemDB

    monkeypatch.setenv("FORTKNOXX_ENV_TOKENS", extra.get("ENV_TOKENS", "enabled"))
    db = MemDB()
    if admin:
        db.users.docs.append({"_id": "usr_1", "tenant_id": "default", "role": "admin", "disabled_at": None})
    if ok:
        await check_startup(db, load_settings(sso_env(**extra)))
    else:
        with pytest.raises(ValueError, match="FORTKNOXX_"):
            await check_startup(db, load_settings(sso_env(**extra)))
