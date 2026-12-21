"""Identity manager: recipes, swap, refresh, credential store (PRD Part II task 2.1)."""

from __future__ import annotations

import asyncio
import base64
import json

import httpx
import pytest
from cryptography.fernet import Fernet

from engines.api_testing.credential_store import (
    CredentialStoreUnavailable,
    FernetCipher,
    mask,
    public_view,
    seal,
    unseal,
)
from engines.api_testing.identities import (
    Exchange,
    Identity,
    IdentitySession,
    anonymous,
    parse_recipe,
    swap,
)
from engines.api_testing.recipes import AuthMaterial, LoginFailed, jwt_expiry, login


def _jwt(exp: int) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"sub": "7", "exp": exp}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{body}.sig"


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _login(recipe: dict, handler) -> AuthMaterial:
    async def go():
        async with _client(handler) as client:
            return await login(parse_recipe(recipe), client)
    return asyncio.run(go())


# ---- recipes ---------------------------------------------------------------

def test_should_build_static_header_and_cookie_material():
    m = _login({"kind": "static_header", "header_name": "X-Api-Key", "value": "k-123"}, lambda r: None)
    assert m.headers == {"X-Api-Key": "k-123"}
    m = _login({"kind": "cookie", "cookie": "sid=abc; csrftoken=xyz"}, lambda r: None)
    assert m.cookies == {"sid": "abc", "csrftoken": "xyz"}


def test_should_read_json_login_token_at_dotted_path_and_its_expiry():
    token = _jwt(2_000_000_000)

    def handler(request: httpx.Request) -> httpx.Response:
        assert json.loads(request.content) == {"email": "a@x.io", "password": "pw"}
        return httpx.Response(200, json={"authentication": {"token": token}})

    m = _login({"kind": "json_login", "login_url": "https://app/x", "username": "a@x.io", "password": "pw",
                "token_path": "authentication.token"}, handler)
    assert m.headers == {"Authorization": f"Bearer {token}"}
    assert m.expires_at == 2_000_000_000


def test_should_fail_json_login_without_leaking_password():
    with pytest.raises(LoginFailed) as err:
        _login({"kind": "json_login", "login_url": "https://app/x", "username": "u", "password": "hunter2"},
               lambda r: httpx.Response(401, json={"error": "bad"}))
    assert "hunter2" not in str(err.value)


def test_should_post_form_with_csrf_field_and_keep_cookies():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text='<input type="hidden" name="csrf" value="tok42">',
                                  headers={"Set-Cookie": "pre=1"})
        assert b"csrf=tok42" in request.content
        return httpx.Response(302, headers={"Set-Cookie": "session=s1"})

    m = _login({"kind": "form_login", "login_url": "https://app/login", "username": "u", "password": "p",
                "csrf_field": "csrf"}, handler)
    assert m.cookies == {"pre": "1", "session": "s1"}


@pytest.mark.parametrize(("kind", "grant"), [("oauth2_client_credentials", "client_credentials"),
                                             ("oauth2_password", "password")])
def test_should_exchange_oauth2_grants(kind, grant):
    def handler(request: httpx.Request) -> httpx.Response:
        assert f"grant_type={grant}".encode() in request.content
        return httpx.Response(200, json={"access_token": "at", "expires_in": 60})

    extra = {"client_secret": "cs"} if kind == "oauth2_client_credentials" else {"username": "u", "password": "p"}
    m = _login({"kind": kind, "token_url": "https://idp/token", "client_id": "c", **extra}, handler)
    assert m.headers == {"Authorization": "Bearer at"} and m.expires_at is not None


def test_should_reject_unknown_recipe_fields():
    with pytest.raises(ValueError):
        parse_recipe({"kind": "cookie", "cookie": "a=b", "role": "admin"})


def test_should_decode_jwt_expiry_without_verification():
    assert jwt_expiry("Bearer " + _jwt(123)) == 123 and jwt_expiry("opaque") is None


# ---- swap / anonymous ------------------------------------------------------

def test_should_swap_all_auth_material_and_keep_path_and_body():
    a = AuthMaterial(headers={"Authorization": "Bearer A", "X-Tenant-Key": "ta"}, cookies={"sid": "A"})
    b = AuthMaterial(headers={"Authorization": "Bearer B"}, cookies={"sid": "B"})
    ex = Exchange("PUT", "https://app/api/orders/9?x=1",
                  headers={"Authorization": "Bearer A", "X-Tenant-Key": "ta", "X-CSRF-Token": "csrfA",
                           "Content-Type": "application/json"},
                  cookies={"sid": "A", "other": "A2"}, json={"qty": 2})
    out = swap(ex, b, source=a)
    sent = json.dumps(out.to_request_kwargs())
    for value in ("Bearer A", '"ta"', "csrfA", "sid=A", "A2", "X-Tenant-Key"):
        assert value not in sent  # none of A's material survives
    assert out.method == "PUT" and out.url == ex.url and out.json == {"qty": 2}
    assert out.headers == {"Content-Type": "application/json", "Authorization": "Bearer B"}
    assert out.cookies == {"sid": "B"}


def test_should_strip_everything_for_anonymous():
    ex = Exchange("GET", "https://app/me", headers={"Authorization": "x", "Accept": "*/*"}, cookies={"s": "1"})
    out = anonymous(ex)
    assert out.headers == {"Accept": "*/*"} and out.cookies == {}


# ---- session refresh -------------------------------------------------------

def test_should_refresh_on_401_only_after_an_earlier_success():
    logins, statuses = [], iter([200, 401, 200])

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            logins.append(1)
            return httpx.Response(200, json={"token": f"t{len(logins)}"})
        return httpx.Response(next(statuses))

    recipe = parse_recipe({"kind": "json_login", "login_url": "https://app/login", "username": "u", "password": "p"})

    async def go():
        async with _client(handler) as client:
            s = IdentitySession(Identity("alice", recipe=recipe), client)
            first = await s.send(Exchange("GET", "https://app/a"))
            second = await s.send(Exchange("GET", "https://app/a"))
            return first.status_code, second.status_code, s.material.headers["Authorization"]

    assert asyncio.run(go()) == (200, 200, "Bearer t2")
    assert len(logins) == 2


def test_should_not_refresh_when_first_request_is_401():
    logins = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            logins.append(1)
            return httpx.Response(200, json={"token": "t"})
        return httpx.Response(401)

    recipe = parse_recipe({"kind": "json_login", "login_url": "https://app/login", "username": "u", "password": "p"})

    async def go():
        async with _client(handler) as client:
            return (await IdentitySession(Identity("a", recipe=recipe), client).send(Exchange("GET", "https://app/a")))

    assert asyncio.run(go()).status_code == 401 and len(logins) == 1


def test_should_relogin_when_jwt_expired():
    recipe = parse_recipe({"kind": "json_login", "login_url": "https://app/login", "username": "u", "password": "p"})
    logins = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            logins.append(1)
            return httpx.Response(200, json={"token": _jwt(1000)})
        return httpx.Response(200)

    async def go():
        async with _client(handler) as client:
            s = IdentitySession(Identity("a", recipe=recipe), client, clock=lambda: 2000.0)
            await s.send(Exchange("GET", "https://app/a"))
            await s.send(Exchange("GET", "https://app/a"))

    asyncio.run(go())
    assert len(logins) == 2


# ---- credential store ------------------------------------------------------

class _Svc:
    def __init__(self) -> None:
        self.f, self.ephemeral = Fernet(Fernet.generate_key()), False

    def encrypt(self, s: str) -> str:
        return self.f.encrypt(s.encode()).decode()

    def decrypt(self, s: str) -> str:
        return self.f.decrypt(s.encode()).decode()


def test_should_encrypt_only_secret_fields_and_round_trip():
    recipe = {"kind": "json_login", "login_url": "https://app/l", "username": "u", "password": "hunter2"}
    cipher = FernetCipher(_Svc())
    sealed = seal(recipe, cipher)
    assert sealed["password"].startswith("fernet:v1:") and "hunter2" not in json.dumps(sealed)
    assert sealed["login_url"] == recipe["login_url"]
    assert unseal(sealed, cipher) == recipe
    assert public_view(sealed)["password"] == "<set>"


def test_should_refuse_ephemeral_or_missing_master_key(monkeypatch):
    svc = _Svc()
    svc.ephemeral = True
    with pytest.raises(CredentialStoreUnavailable):
        FernetCipher(svc)
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    with pytest.raises(CredentialStoreUnavailable):
        FernetCipher()


def test_should_mask_tokens_to_prefix_and_last_four():
    assert mask("eyJhbGciOiJIUzI1NiJ9.payload.sig1234") == "eyJ…1234"
    assert mask("short") == "…rt"
