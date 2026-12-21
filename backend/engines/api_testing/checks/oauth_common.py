"""Shared pieces for the OAuth flow tests (task 4.5): config, requests, oracles, masking.

Only server-observable behaviour is tested, over plain HTTP with no browser.
Redirects are never followed; the oracle reads ``Location`` headers, so an
attacker-controlled URI (``.invalid`` / ``.test`` names) is never fetched.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from engines.api_testing.evidence import Step, record
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.proof import Verdict, is_real_success

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
_CREDENTIAL_KEYS = ("code", "access_token", "refresh_token", "id_token")
_QS_SECRET = re.compile(r"((?:code|access_token|refresh_token|id_token|client_secret|code_verifier)=)([^&#\s\"']+)")
_JSON_SECRET = re.compile(r'("(?:access_token|refresh_token|id_token)"\s*:\s*")([^"]+)')


class OAuthFlowConfig(BaseModel):
    """What the tests need to drive one authorization server."""

    model_config = ConfigDict(extra="forbid")

    authorization_endpoint: str
    token_endpoint: str
    client_id: str = Field(min_length=1)
    redirect_uri: str
    scope: str = "openid"
    client_secret: SecretStr | None = None

    @field_validator("authorization_endpoint", "token_endpoint", "redirect_uri")
    @classmethod
    def _http_url(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("must be an absolute http(s) URL")
        return value


def nonce(prefix: str = "fkx") -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


def _mask_value(value: str) -> str:
    return f"{value[:2]}…{value[-2:]}" if len(value) > 8 else "…"


def scrub(text: str) -> str:
    """Mask codes, tokens and secrets in a URL, header value or body excerpt."""
    text = _QS_SECRET.sub(lambda m: m.group(1) + _mask_value(m.group(2)), text)
    return _JSON_SECRET.sub(lambda m: m.group(1) + _mask_value(m.group(2)), text)


def scrub_step(step: Step) -> Step:
    """Mask credentials in a recorded step (Location, body) and drop the raw request body."""
    step.response_headers = {k: scrub(v) for k, v in step.response_headers.items()}
    step.body_excerpt = scrub(step.body_excerpt)
    step.exchange = dataclasses.replace(step.exchange, url=scrub(step.exchange.url), content=None)
    return step


def authorize_url(cfg: OAuthFlowConfig, **overrides: str | None) -> str:
    """Authorization request URL; an override of ``None`` removes that parameter."""
    params: dict[str, str | None] = {
        "response_type": "code", "client_id": cfg.client_id, "redirect_uri": cfg.redirect_uri,
        "scope": cfg.scope, "state": nonce("st"),
    }
    params.update(overrides)
    return f"{cfg.authorization_endpoint}?{urlencode({k: v for k, v in params.items() if v is not None})}"


async def authorize(label: str, session: IdentitySession, cfg: OAuthFlowConfig,
                    **overrides: str | None) -> tuple[httpx.Response | None, Step]:
    """GET the authorization endpoint as ``session``; the step is masked."""
    exchange = Exchange("GET", authorize_url(cfg, **overrides))
    try:
        resp = await session.send(exchange)
    except httpx.HTTPError:
        resp = None
    return resp, scrub_step(record(label, session.identity.name, exchange, resp))


async def redeem(label: str, session: IdentitySession, cfg: OAuthFlowConfig, code: str,
                 verifier: str | None = None) -> tuple[httpx.Response | None, Step]:
    """POST an authorization_code grant to the token endpoint."""
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": cfg.redirect_uri,
            "client_id": cfg.client_id}
    if verifier is not None:
        form["code_verifier"] = verifier
    if cfg.client_secret is not None:
        form["client_secret"] = cfg.client_secret.get_secret_value()
    exchange = Exchange("POST", cfg.token_endpoint, headers=dict(FORM), content=urlencode(form).encode())
    try:
        resp = await session.send(exchange)
    except httpx.HTTPError:
        resp = None
    return resp, scrub_step(record(label, session.identity.name, exchange, resp))


def location_of(resp: httpx.Response | None, base: str) -> str | None:
    """Absolute ``Location`` of a 3xx response, else ``None``."""
    if resp is None or not 300 <= resp.status_code < 400:
        return None
    loc = resp.headers.get("location")
    return urljoin(base, loc) if loc else None


def callback_params(location: str | None) -> dict[str, str]:
    """Query and fragment parameters of a redirect target (fragment wins)."""
    if not location:
        return {}
    parsed = urlparse(location)
    return {**dict(parse_qsl(parsed.query)), **dict(parse_qsl(parsed.fragment))}


def target_of(location: str) -> str:
    """The redirect target without its query string and fragment."""
    return re.split(r"[?#]", location, maxsplit=1)[0]


def issued_to(resp: httpx.Response | None, base: str, uri: str) -> Verdict:
    """Passes when the server sent a credential (code or token) to exactly ``uri``.

    Reads the ``Location`` header; a 2xx page that renders ``uri`` next to a
    credential parameter also counts.
    """
    loc = location_of(resp, base)
    if loc is not None:
        hit = target_of(loc) == uri and any(k in callback_params(loc) for k in ("code", "access_token"))
        return Verdict(hit, "signature", f"redirected to {'the tested URI' if hit else 'another target'}")
    if resp is not None and 200 <= resp.status_code < 300:
        body = resp.text
        hit = uri in body and bool(re.search(r"(?:code|access_token)=", body))
        return Verdict(hit, "signature", "credential rendered into page" if hit else "no credential rendered")
    return Verdict(False, "signature", f"status {resp.status_code if resp is not None else 'error'}")


def got_code(resp: httpx.Response | None, base: str, uri: str) -> str | None:
    """The authorization code the server sent to ``uri``, if any."""
    loc = location_of(resp, base)
    if loc is None or target_of(loc) != uri:
        return None
    return callback_params(loc).get("code")


def token_issued(resp: httpx.Response | None) -> Verdict:
    hit = bool(resp is not None and is_real_success(resp) and "access_token" in resp.text)
    return Verdict(hit, "marker", "access_token issued" if hit else "no access_token")
