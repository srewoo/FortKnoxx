"""Two-factor login of test users: the code itself, and the ways apps ask for it."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from engines.api_testing.credential_store import public_view
from engines.api_testing.identities import parse_recipe
from engines.api_testing.recipes import LoginFailed, login
from engines.api_testing.totp import totp

# The key of the RFC 6238 test vectors, "12345678901234567890", in base32.
SECRET = "GEZDGNBVGY3TQOJQ" * 2  # noqa: S105 - published test vector


@pytest.mark.parametrize(
    ("now", "code"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")],
)
def test_rfc_6238_vectors(now, code):
    assert totp(SECRET, now) == code
    assert totp(f" {SECRET[:4].lower()}-{SECRET[4:]} ", now) == code  # as apps print it


def _json(**extra):
    base = {"kind": "json_login", "login_url": "https://a.test/login", "username": "u", "password": "pw"}
    return parse_recipe({**base, "totp_secret": SECRET, **extra})


async def _login(recipe, handler):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await login(recipe, client)


@pytest.mark.asyncio
async def test_code_together_with_the_password():
    def app(request):
        is_right = json.loads(request.content)["otp"] == totp(SECRET)
        return httpx.Response(200 if is_right else 401, json={"token": "t"})

    assert (await _login(_json(totp_field="otp"), app)).headers == {"Authorization": "Bearer t"}


@pytest.mark.asyncio
async def test_temporary_token_and_second_request():
    """Juice Shop answers the password with a 401 that carries the temporary token."""

    def app(request):
        body = json.loads(request.content)
        if request.url.path == "/login":
            assert "totpToken" not in body
            return httpx.Response(401, json={"data": {"tmpToken": "tmp"}})
        assert body == {"tmpToken": "tmp", "totpToken": totp(SECRET)}
        return httpx.Response(200, json={"auth": {"token": "real"}})

    recipe = _json(totp_url="https://a.test/2fa", totp_field="totpToken", totp_token_path="data.tmpToken",
                   totp_token_field="tmpToken", token_path="auth.token")  # fmt: skip
    assert (await _login(recipe, app)).headers["Authorization"] == "Bearer real"


@pytest.mark.asyncio
async def test_a_wrong_password_is_not_mistaken_for_a_second_step():
    def app(_request):
        return httpx.Response(401, json={"error": "no"})

    for extra in ({}, {"totp_token_path": "data.tmpToken", "totp_token_field": "tmpToken"}):
        with pytest.raises(LoginFailed, match="401"):
            await _login(_json(totp_url="https://a.test/2fa", **extra), app)


@pytest.mark.asyncio
async def test_form_login_keeps_the_session_for_the_code():
    def app(request):
        form = parse_qs(request.content.decode())
        if request.url.path == "/login":
            return httpx.Response(302, headers={"Set-Cookie": "sid=half"})
        assert request.headers["Cookie"] == "sid=half" and form["code"] == [totp(SECRET)]
        return httpx.Response(302, headers={"Set-Cookie": "sid=full"})

    recipe = parse_recipe({"kind": "form_login", "login_url": "https://a.test/login", "username": "u",
                           "password": "pw", "totp_secret": SECRET, "totp_url": "https://a.test/code"})  # fmt: skip
    assert (await _login(recipe, app)).cookies == {"sid": "full"}


def test_the_secret_is_checked_and_never_shown():
    with pytest.raises(ValidationError, match="base32"):
        _json(totp_secret="not base32!!")
    assert SECRET not in str(public_view({"kind": "json_login", "totp_secret": SECRET}))
