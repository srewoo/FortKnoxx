"""How a test user's login is given to ZAP.

Static credentials (bearer token, cookie, API key, custom headers) become
replacer rules limited to the target's origin, so they are never sent to
another host. A form login is ZAP context authentication. Anything else is
named in the result: the run must not look authenticated when it was not.
"""

from __future__ import annotations

import re
from typing import Any

from .config import (
    AuthConfig,
    FormAuthConfig,
    JwtAuthConfig,
    OAuthClientCredentialsConfig,
)
from .scope import origin_pattern

_KNOWN = {"bearer_token", "cookie", "headers", "jwt", "form", "oauth_client_credentials"}
_METADATA = {"identity", "user_id"}
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_RULE_NAME = "fortknoxx-auth-header"


def coerce_auth(value: dict | AuthConfig | None) -> AuthConfig | None:
    """Accept the API layer's dicts or a typed config. ``None`` only when no login was given.

    Schema: ``bearer_token``, ``cookie``, ``headers`` (as a saved test user
    produces them), or ``jwt`` / ``form`` / ``oauth_client_credentials``.
    """
    if value is None or isinstance(value, AuthConfig):
        return value
    if not value:
        return None
    auth = AuthConfig(unrepresented=[repr(k) for k in sorted(set(value) - _KNOWN - _METADATA) if value[k]])
    _add_static(auth, value)
    if jwt := value.get("jwt"):
        auth.jwt = JwtAuthConfig(**jwt)
    if form := value.get("form"):
        auth.form = FormAuthConfig(**form)
    if cc := value.get("oauth_client_credentials"):
        auth.oauth_client_credentials = OAuthClientCredentialsConfig(**cc)
    if not auth.is_set and not auth.unrepresented:
        auth.unrepresented.append("a login with no token, cookie or header")
    return auth


def _add_static(auth: AuthConfig, value: dict[str, Any]) -> None:
    headers = value.get("headers") or {}
    if not isinstance(headers, dict):
        auth.unrepresented.append("'headers' that are not a name-to-value map")
        headers = {}
    auth.headers = {str(k): v for k, v in headers.items()}
    cookie, token = value.get("cookie"), value.get("bearer_token")
    if token:
        auth.jwt = JwtAuthConfig(token=str(token))
        if cookie and not any(name.lower() == "cookie" for name in auth.headers):
            auth.headers["Cookie"] = str(cookie)
    elif cookie:
        auth.jwt = JwtAuthConfig(token=str(cookie), header="Cookie", scheme="")


def request_headers(auth: AuthConfig | None) -> tuple[dict[str, str], list[str]]:
    """The headers ZAP adds for this user, and what of the login it cannot be given."""
    if auth is None:
        return {}, []
    wanted: dict[str, tuple[str, Any]] = {}
    if auth.jwt:
        wanted[auth.jwt.header.lower()] = (auth.jwt.header, f"{auth.jwt.scheme} {auth.jwt.token}".strip())
    wanted.update({name.lower(): (name, value) for name, value in auth.headers.items()})
    problems = list(auth.unrepresented)
    if auth.oauth_client_credentials:
        problems.append("the OAuth client-credentials login")
    headers: dict[str, str] = {}
    for name, value in wanted.values():
        if _HEADER_NAME.match(name) and isinstance(value, str) and value and not set("\r\n\0") & set(value):
            headers[name] = value
        else:
            problems.append(f"the header {name[:60]!r}, which is not a valid request header")
    return headers, problems


def replacer_job(auth: AuthConfig | None, target_url: str) -> dict[str, Any] | None:
    headers, _ = request_headers(auth)
    if not headers:
        return None
    url = origin_pattern(target_url)
    return {
        "type": "replacer",
        "parameters": {"deleteAllRules": True},
        "rules": [{
            # ZAP keys its rules by description, so each one needs its own.
            "description": _RULE_NAME if index == 0 else f"{_RULE_NAME}-{index}",
            "url": url,
            "matchType": "req_header",
            "matchString": name,
            "matchRegex": False,
            "replacementString": value,
        } for index, (name, value) in enumerate(headers.items())],
    }  # fmt: skip


def context_login(auth: AuthConfig | None) -> dict[str, Any]:
    """The ``authentication`` and ``users`` of the ZAP context; empty unless ZAP logs in itself."""
    if not auth or not auth.form:
        return {}
    form = auth.form
    return {
        "authentication": {
            "method": "form",
            "parameters": {
                "loginPageUrl": form.login_url,
                "loginRequestUrl": form.login_url,
                "loginRequestBody": form.login_request_body,
            },
            "verification": _verification(form.logged_in_indicator_regex, form.logged_out_indicator_regex),
        },
        "users": [{"name": "primary", "credentials": {"username": form.username, "password": form.password}}],
    }


def _verification(logged_in: str | None, logged_out: str | None) -> dict[str, Any]:
    block: dict[str, Any] = {"method": "poll", "pollFrequency": 60, "pollUnits": "requests"}
    if logged_in:
        block["loggedInRegex"] = logged_in
    if logged_out:
        block["loggedOutRegex"] = logged_out
    return block


def zap_user(auth: AuthConfig | None) -> str | None:
    """ZAP user name for jobs, only when the context actually defines one.

    Referencing an undefined user makes every AF job fail.
    """
    return "primary" if auth and auth.form else None


def secrets_of(auth: AuthConfig | None) -> list[str]:
    """Every secret string of the login, to keep it out of reasons and warnings."""
    if auth is None:
        return []
    values = [str(v) for v in request_headers(auth)[0].values()]
    if auth.jwt:
        values.append(auth.jwt.token)
    if auth.form:
        values.append(auth.form.password)
    if auth.oauth_client_credentials:
        values.append(auth.oauth_client_credentials.client_secret)
    parts = [p for v in values for p in re.split(r"[\s;=]+", v)]
    return sorted({v for v in values + parts if len(v) >= 6}, key=len, reverse=True)
