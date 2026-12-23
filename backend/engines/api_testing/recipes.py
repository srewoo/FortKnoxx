"""Login recipes for test identities (PRD F5, task 2.1).

A recipe says how to obtain auth material for one test user:

* ``static_header`` — a fixed header (``Authorization: Bearer …``, ``X-Api-Key``).
* ``cookie``        — a fixed ``Cookie`` string.
* ``json_login``    — POST JSON credentials, read the token at a dotted path.
* ``form_login``    — POST a form (fetching a CSRF field first if named), keep cookies.
* ``oauth2_client_credentials`` / ``oauth2_password`` — RFC 6749 token endpoint.

Every request goes through the caller's (guarded) ``httpx.AsyncClient``.
"""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from engines.api_testing.totp import decode_secret, totp

_URL = Field(min_length=1, max_length=2048)
_SECRET = Field(min_length=1, max_length=8192)


class _Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")


class StaticHeader(_Recipe):
    kind: Literal["static_header"]
    header_name: str = Field(default="Authorization", min_length=1, max_length=128)
    value: str = _SECRET


class CookieRecipe(_Recipe):
    kind: Literal["cookie"]
    cookie: str = _SECRET


class _TwoFactor(_Recipe):
    """Second factor. Without ``totp_url`` the code is sent along with the password."""

    totp_secret: str | None = Field(default=None, min_length=8, max_length=256)
    totp_field: str = Field(default="code", min_length=1, max_length=128)
    totp_url: str | None = Field(default=None, max_length=2048)

    @field_validator("totp_secret")
    @classmethod
    def _is_a_secret(cls, value: str | None) -> str | None:
        if value is not None:
            decode_secret(value)
        return value

    def code(self) -> dict[str, str]:
        return {self.totp_field: totp(self.totp_secret)} if self.totp_secret else {}


class JsonLogin(_TwoFactor):
    kind: Literal["json_login"]
    login_url: str = _URL
    username_field: str = "email"
    password_field: str = "password"
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    token_path: str = Field(default="token", max_length=256, description="Dotted path, e.g. authentication.token")
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    # Some apps answer the password with a temporary token to send along with the code.
    totp_token_path: str | None = Field(default=None, max_length=256)
    totp_token_field: str | None = Field(default=None, max_length=128)


class FormLogin(_TwoFactor):
    kind: Literal["form_login"]
    login_url: str = _URL
    username_field: str = "username"
    password_field: str = "password"
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    csrf_field: str | None = Field(default=None, max_length=128)


class OAuth2ClientCredentials(_Recipe):
    kind: Literal["oauth2_client_credentials"]
    token_url: str = _URL
    client_id: str = Field(min_length=1, max_length=512)
    client_secret: str = _SECRET
    scope: str | None = None


class OAuth2Password(_Recipe):
    kind: Literal["oauth2_password"]
    token_url: str = _URL
    client_id: str = Field(min_length=1, max_length=512)
    client_secret: str | None = None
    username: str = Field(min_length=1, max_length=512)
    password: str = _SECRET
    scope: str | None = None


Recipe = Annotated[
    StaticHeader | CookieRecipe | JsonLogin | FormLogin | OAuth2ClientCredentials | OAuth2Password,
    Field(discriminator="kind"),
]


class LoginFailed(RuntimeError):
    """The recipe did not yield usable auth material. Message never contains secrets."""


@dataclass
class AuthMaterial:
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    expires_at: float | None = None

    def is_expired(self, now: float | None = None, skew_s: float = 30.0) -> bool:
        return self.expires_at is not None and (now or time.time()) >= self.expires_at - skew_s


def jwt_expiry(token: str) -> float | None:
    """``exp`` of a JWT, decoded WITHOUT verification (our own test user's token)."""
    parts = token.removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return float(claims["exp"]) if isinstance(claims, dict) and "exp" in claims else None
    except (ValueError, KeyError, TypeError):
        return None


def _dig(doc: Any, path: str) -> Any:
    for part in path.removeprefix("$.").split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _cookie_map(raw: str) -> dict[str, str]:
    pairs = (p.split("=", 1) for p in raw.split(";") if "=" in p)
    return {k.strip(): v.strip() for k, v in pairs}


def _json_of(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError as exc:
        raise LoginFailed("json_login: response is not JSON") from exc


async def _json_second_step(r: JsonLogin, first: httpx.Response, client: httpx.AsyncClient) -> httpx.Response:
    """Send the code. The first answer may well be a 401 that says a code is needed."""
    body: dict[str, Any] = r.code()
    if r.totp_token_path and r.totp_token_field:
        temporary = _dig(_json_of(first), r.totp_token_path)
        if not temporary:
            raise LoginFailed(f"json_login: HTTP {first.status_code}, nothing at '{r.totp_token_path}'")
        body[r.totp_token_field] = temporary
    elif first.status_code >= 400:
        raise LoginFailed(f"json_login: HTTP {first.status_code}")
    cookies = "; ".join(f"{k}={v}" for k, v in first.cookies.items())
    return await client.post(r.totp_url, json=body, headers={"Cookie": cookies} if cookies else None)


async def _json_login(r: JsonLogin, client: httpx.AsyncClient) -> AuthMaterial:
    has_second_step = bool(r.totp_secret and r.totp_url)
    body = {r.username_field: r.username, r.password_field: r.password}
    resp = await client.post(r.login_url, json=body if has_second_step else {**body, **r.code()})
    cookies = dict(resp.cookies)
    if has_second_step:
        resp = await _json_second_step(r, resp, client)
        cookies |= dict(resp.cookies)
    if resp.status_code >= 400:
        raise LoginFailed(f"json_login: HTTP {resp.status_code}")
    token = _dig(_json_of(resp), r.token_path)
    if not isinstance(token, str) or not token:
        raise LoginFailed(f"json_login: no token at '{r.token_path}'")
    return AuthMaterial(headers={r.token_header: f"{r.token_prefix}{token}"}, cookies=cookies,
                        expires_at=jwt_expiry(token))


async def _form_login(r: FormLogin, client: httpx.AsyncClient) -> AuthMaterial:
    data = {r.username_field: r.username, r.password_field: r.password}
    jar: dict[str, str] = {}
    if r.csrf_field:
        page = await client.get(r.login_url)
        jar.update(page.cookies)
        name = re.escape(r.csrf_field)
        match = re.search(rf'name=["\']{name}["\'][^>]*value=["\']([^"\']*)', page.text) or \
            re.search(rf'value=["\']([^"\']*)["\'][^>]*name=["\']{name}["\']', page.text)
        if not match:
            raise LoginFailed(f"form_login: CSRF field '{r.csrf_field}' not found")
        data[r.csrf_field] = match.group(1)
    steps = [(r.login_url, data if r.totp_url else {**data, **r.code()})]
    if r.totp_secret and r.totp_url:
        steps.append((r.totp_url, r.code()))
    for url, form in steps:
        cookie_header = {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else None
        resp = await client.post(url, data=form, headers=cookie_header)
        jar.update(resp.cookies)
        if resp.status_code >= 400:
            break
    if resp.status_code >= 400 or not jar:
        raise LoginFailed(f"form_login: HTTP {resp.status_code}, {len(jar)} cookies")
    return AuthMaterial(cookies=jar)


async def _oauth2(r: OAuth2ClientCredentials | OAuth2Password, client: httpx.AsyncClient) -> AuthMaterial:
    form = {"grant_type": "client_credentials" if r.kind == "oauth2_client_credentials" else "password",
            "client_id": r.client_id}
    if isinstance(r, OAuth2Password):
        form |= {"username": r.username, "password": r.password}
    if r.client_secret:
        form["client_secret"] = r.client_secret
    if r.scope:
        form["scope"] = r.scope
    resp = await client.post(r.token_url, data=form)
    try:
        doc = resp.json()
    except ValueError:
        doc = {}
    token = doc.get("access_token") if isinstance(doc, dict) else None
    if resp.status_code >= 400 or not token:
        raise LoginFailed(f"{r.kind}: HTTP {resp.status_code}, no access_token")
    expires = time.time() + float(doc["expires_in"]) if doc.get("expires_in") else jwt_expiry(token)
    return AuthMaterial(headers={"Authorization": f"Bearer {token}"}, expires_at=expires)


async def login(recipe: Any, client: httpx.AsyncClient) -> AuthMaterial:
    """Run one recipe (a validated model) and return fresh auth material."""
    if isinstance(recipe, StaticHeader):
        return AuthMaterial(headers={recipe.header_name: recipe.value}, expires_at=jwt_expiry(recipe.value))
    if isinstance(recipe, CookieRecipe):
        return AuthMaterial(cookies=_cookie_map(recipe.cookie))
    if isinstance(recipe, JsonLogin):
        return await _json_login(recipe, client)
    if isinstance(recipe, FormLogin):
        return await _form_login(recipe, client)
    if isinstance(recipe, OAuth2ClientCredentials | OAuth2Password):
        return await _oauth2(recipe, client)
    raise LoginFailed(f"unknown recipe {type(recipe).__name__}")
