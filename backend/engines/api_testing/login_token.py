"""Logins that answer in JSON: a token or session cookie, and the OAuth2 token endpoint."""

from __future__ import annotations

import time
from typing import Any

import httpx

from engines.api_testing.auth_material import AuthMaterial, LoginFailed, jwt_expiry
from engines.api_testing.login_form import SSO
from engines.api_testing.login_signals import (
    csrf_headers,
    is_login_address,
    json_of,
    leaves_site,
    redirect_target,
    signature,
)
from engines.api_testing.recipe_models import JsonLogin, OAuth2ClientCredentials, OAuth2Password

_ERROR_KEYS = ("error", "errors", "err", "exception", "fault")


def _dig(doc: Any, path: str) -> Any:
    for part in path.removeprefix("$.").split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _says_no(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    failed = str(doc.get("status", "")).lower() in {"error", "fail", "failed"}
    return failed or any(doc.get(k) for k in _ERROR_KEYS) or doc.get("success") is False


async def _post(
    client: httpx.AsyncClient, url: str, body: dict[str, Any]
) -> tuple[httpx.Response, dict[str, str]]:
    """POST the credentials; answer a CSRF cookie with its header once, as the app's own page would."""
    resp = await client.post(url, json=body)
    cookies = dict(resp.cookies)
    extra = csrf_headers(cookies) if resp.status_code in (403, 419) else {}
    if extra:
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        resp = await client.post(url, json=body, headers={**extra, "Cookie": cookie})
        cookies |= dict(resp.cookies)
    return resp, cookies


def _refused(r: JsonLogin, resp: httpx.Response) -> str | None:
    target = redirect_target(resp, r.login_url)
    if leaves_site(target, r.login_url):
        return SSO
    if resp.status_code >= 400:
        hint = "; the application may want a CSRF token" if resp.status_code in (403, 419) else ""
        return f"HTTP {resp.status_code}{hint}"
    if target and is_login_address(target, r.login_url):
        return "the application sent the login back to the login page"
    return None


async def _second_step(r: JsonLogin, first: httpx.Response, client: httpx.AsyncClient) -> httpx.Response:
    """Send the code. The first answer may well be a 401 that says a code is needed."""
    body: dict[str, Any] = r.code()
    if r.totp_token_path and r.totp_token_field:
        temporary = _dig(json_of(first), r.totp_token_path)
        if not temporary:
            raise LoginFailed(f"json_login: HTTP {first.status_code}, nothing at '{r.totp_token_path}'",
                              signature(first))  # fmt: skip
        body[r.totp_token_field] = temporary
    elif first.status_code >= 400:
        raise LoginFailed(f"json_login: HTTP {first.status_code}", signature(first))
    cookies = "; ".join(f"{k}={v}" for k, v in first.cookies.items())
    return await client.post(r.totp_url, json=body, headers={"Cookie": cookies} if cookies else None)


def _json_material(r: JsonLogin, resp: httpx.Response, cookies: dict[str, str]) -> AuthMaterial:
    doc = json_of(resp)
    token = _dig(doc, r.token_path)
    landing = redirect_target(resp, r.login_url)
    if isinstance(token, str) and token:
        return AuthMaterial(headers={r.token_header: f"{r.token_prefix}{token}"}, cookies=cookies,
                            expires_at=jwt_expiry(token), landing=landing, answer=signature(resp))  # fmt: skip
    # Many apps sign in with a cookie alone. A token path the user chose must still be there.
    answered_as_api = doc is not None or not resp.text.strip()
    if cookies and answered_as_api and r.token_path in ("", "token") and not _says_no(doc):
        return AuthMaterial(cookies=cookies, landing=landing, answer=signature(resp))
    if doc is None:
        raise LoginFailed("json_login: response is not JSON", signature(resp), cookies)
    raise LoginFailed(f"json_login: no token at '{r.token_path}'", signature(resp), cookies)


async def json_login(r: JsonLogin, client: httpx.AsyncClient) -> AuthMaterial:
    has_second_step = bool(r.totp_secret and r.totp_url)
    body = {r.username_field: r.username, r.password_field: r.password}
    resp, cookies = await _post(client, r.login_url, body if has_second_step else {**body, **r.code()})
    if has_second_step:
        resp = await _second_step(r, resp, client)
        cookies |= dict(resp.cookies)
    reason = _refused(r, resp)
    if reason:
        raise LoginFailed(f"json_login: {reason}", signature(resp), cookies)
    return _json_material(r, resp, cookies)


async def oauth2_login(
    r: OAuth2ClientCredentials | OAuth2Password, client: httpx.AsyncClient
) -> AuthMaterial:
    form = {"grant_type": "client_credentials" if r.kind == "oauth2_client_credentials" else "password",
            "client_id": r.client_id}  # fmt: skip
    if isinstance(r, OAuth2Password):
        form |= {"username": r.username, "password": r.password}
    if r.client_secret:
        form["client_secret"] = r.client_secret
    if r.scope:
        form["scope"] = r.scope
    resp = await client.post(r.token_url, data=form)
    doc = json_of(resp)
    token = doc.get("access_token") if isinstance(doc, dict) else None
    if resp.status_code >= 400 or not token:
        raise LoginFailed(f"{r.kind}: HTTP {resp.status_code}, no access_token", signature(resp))
    expires = time.time() + float(doc["expires_in"]) if doc.get("expires_in") else jwt_expiry(token)
    return AuthMaterial(
        headers={"Authorization": f"Bearer {token}"}, expires_at=expires, answer=signature(resp)
    )
