"""Login recipes for test identities (PRD F5, task 2.1).

A recipe says how to obtain auth material for one test user:

* ``static_header`` — a fixed header (``Authorization: Bearer …``, ``X-Api-Key``).
* ``cookie``        — a fixed ``Cookie`` string.
* ``json_login``    — POST JSON credentials, read a token or keep the session cookie.
* ``form_login``    — submit the login page's form with its hidden fields, keep cookies.
* ``browser_login``  — a real browser fills the login page (ADR-025).
* ``oauth2_client_credentials`` / ``oauth2_password`` — RFC 6749 token endpoint.

Every request goes through the caller's (guarded) ``httpx.AsyncClient``.
A recipe that returns did not fail outright; ``verify_login`` decides whether
the session is really signed in.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import httpx

from engines.api_testing.auth_material import AuthMaterial, LoginFailed, jwt_expiry
from engines.api_testing.browser.login import browser_login
from engines.api_testing.login_form import form_login
from engines.api_testing.login_signals import csrf_headers
from engines.api_testing.login_token import json_login, oauth2_login
from engines.api_testing.recipe_models import (
    BrowserLogin,
    CookieRecipe,
    FormLogin,
    JsonLogin,
    OAuth2ClientCredentials,
    OAuth2Password,
    Recipe,
    StaticHeader,
)

__all__ = [
    "AuthMaterial", "BrowserLogin", "CookieRecipe", "FormLogin", "JsonLogin", "LoginFailed", "OAuth2ClientCredentials",
    "OAuth2Password", "Recipe", "StaticHeader", "jwt_expiry", "login",
]  # fmt: skip


def _cookie_map(raw: str) -> dict[str, str]:
    pairs = (p.split("=", 1) for p in raw.split(";") if "=" in p)
    return {k.strip(): v.strip() for k, v in pairs}


async def _material(recipe: Any, client: httpx.AsyncClient) -> AuthMaterial:
    if isinstance(recipe, StaticHeader):
        return AuthMaterial(headers={recipe.header_name: recipe.value}, expires_at=jwt_expiry(recipe.value))
    if isinstance(recipe, CookieRecipe):
        return AuthMaterial(cookies=_cookie_map(recipe.cookie))
    if isinstance(recipe, JsonLogin):
        return await json_login(recipe, client)
    if isinstance(recipe, FormLogin):
        return await form_login(recipe, client)
    if isinstance(recipe, BrowserLogin):
        return await browser_login(recipe, client)
    if isinstance(recipe, OAuth2ClientCredentials | OAuth2Password):
        return await oauth2_login(recipe, client)
    raise LoginFailed(f"unknown recipe {type(recipe).__name__}")


async def login(recipe: Any, client: httpx.AsyncClient) -> AuthMaterial:
    """Run one recipe (a validated model) and return fresh auth material."""
    material = await _material(recipe, client)
    extra = csrf_headers(material.cookies)
    return replace(material, headers={**material.headers, **extra}) if extra else material
