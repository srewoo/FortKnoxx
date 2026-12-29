"""What a browser-login recipe may say, and one-time codes computed for it."""

from __future__ import annotations

import base64

import pytest
from pydantic import ValidationError

from engines.api_testing import identity_store
from engines.api_testing.identities import parse_recipe
from engines.api_testing.totp import codes_ahead, totp
from tests.browser.kit import RECIPE


def secret_of(raw: bytes) -> str:
    return base64.b32encode(raw).decode()


# RFC 6238 appendix B, T = 59 and T = 1111111109, 8 digits.
@pytest.mark.parametrize(("algorithm", "length", "early", "late"), [
    ("SHA1", 20, "94287082", "07081804"), ("SHA256", 32, "46119246", "68084774"),
    ("SHA512", 64, "90693936", "25091201")])  # fmt: skip
def test_codes_match_the_rfc_vectors(algorithm, length, early, late):
    secret = secret_of((b"1234567890" * 7)[:length])
    assert totp(secret, 59, algorithm=algorithm, digits=8) == early
    assert totp(secret, 1111111109, algorithm=algorithm, digits=8) == late


def test_codes_ahead_covers_the_following_periods_and_skips_used_ones():
    secret = secret_of(b"1234567890" * 2)
    codes = codes_ahead(secret, now=95, count=3)
    assert [c["valid_from"] for c in codes] == [90, 120, 150]
    assert codes[0]["code"] == totp(secret, 95)
    assert [c["valid_from"] for c in codes_ahead(secret, now=95, count=3, after=90)] == [120, 150, 180]


def test_a_browser_recipe_needs_a_login_check():
    with pytest.raises(ValidationError):
        parse_recipe({k: v for k, v in RECIPE.items() if k != "check_url"})


@pytest.mark.parametrize("change", [
    {"surprise": 1}, {"totp_url": "http://app.test/2fa"}, {"check_url": "http://app.test/account/delete"},
    {"steps": [{"action": "goto", "value": "http://elsewhere"}]}, {"steps": [{"action": "click"}]},
    {"steps": [{"action": "fill", "selector": "#a"}]}, {"steps": [{"action": "wait_for", "selector": "#a"}] * 21},
    {"identity_hosts": ["a.test", "b.test", "c.test", "d.test"]}, {"identity_hosts": ["http://idp.test/x"]},
    {"capture_headers": ["Host"]}, {"capture_headers": ["bad header"]}, {"totp_digits": 4},
])  # fmt: skip
def test_a_recipe_that_oversteps_is_refused(change):
    with pytest.raises(ValidationError):
        parse_recipe({**RECIPE, **change})


def test_login_and_check_addresses_stay_on_the_target():
    for key in ("login_url", "check_url"):
        with pytest.raises(identity_store.RecipeHostError):
            identity_store.check_recipe_hosts({**RECIPE, key: "http://elsewhere.test/x"}, {"app.test"})


def test_an_identity_provider_must_be_one_the_operator_listed(monkeypatch):
    recipe = {**RECIPE, "identity_hosts": ["idp.test"]}
    monkeypatch.delenv("FORTKNOXX_LOGIN_IDP_HOSTS", raising=False)
    with pytest.raises(identity_store.RecipeHostError, match="FORTKNOXX_LOGIN_IDP_HOSTS"):
        identity_store.check_recipe_hosts(recipe, {"app.test"})
    monkeypatch.setenv("FORTKNOXX_LOGIN_IDP_HOSTS", "idp.test, other.test")
    identity_store.check_recipe_hosts(recipe, {"app.test"})
