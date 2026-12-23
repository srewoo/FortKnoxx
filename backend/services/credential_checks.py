"""Ask each provider whether a key works, before it is stored.

Every check is a read-only call that costs nothing. A key that could not be
checked (network down, provider error) raises too: "not verified" is not "valid".
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger(__name__)

GITHUB_API_URL = "https://api.github.com"
GITLAB_API_URL = "https://gitlab.com/api/v4"


class CredentialError(ValueError):
    """The credential was not accepted. The message is safe to show to the user."""


@dataclass(frozen=True)
class KeyCheck:
    label: str
    url: str
    header: str
    prefix: str = ""
    extra: tuple[tuple[str, str], ...] = ()


KEY_CHECKS: dict[str, KeyCheck] = {
    "openai_api_key": KeyCheck("OpenAI", "https://api.openai.com/v1/models", "Authorization", "Bearer "),
    "anthropic_api_key": KeyCheck(
        "Anthropic",
        "https://api.anthropic.com/v1/models",
        "x-api-key",
        extra=(("anthropic-version", "2023-06-01"),),
    ),
    "gemini_api_key": KeyCheck(
        "Gemini", "https://generativelanguage.googleapis.com/v1beta/models", "x-goog-api-key"
    ),
    # /rate_limit rather than /user: it accepts every GitHub token type.
    "github_token": KeyCheck("GitHub", f"{GITHUB_API_URL}/rate_limit", "Authorization", "Bearer "),
}


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=10.0))


async def _get(label: str, url: str, headers: dict[str, str]) -> httpx.Response:
    try:
        async with _client() as client:
            return await client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("Could not reach %s to check a key: %s", label, type(exc).__name__)
        raise CredentialError(f"Could not reach {label} to check the key; nothing was saved") from exc


def _require_plain(label: str, value: str) -> None:
    if not value or not value.isascii() or not value.isprintable() or " " in value:
        raise CredentialError(f"{label} key contains spaces or invalid characters")


def _raise_for(label: str, resp: httpx.Response) -> None:
    code, body = resp.status_code, resp.text
    if code == 200:
        return
    # A restricted OpenAI key is genuine even if it may not list models.
    if label == "OpenAI" and code == 403 and "Missing scopes" in body:
        return
    # Gemini answers 400, not 401, for a bad key.
    if code in (401, 403) or (code == 400 and "API_KEY_INVALID" in body):
        raise CredentialError(f"{label} rejected this key")
    raise CredentialError(f"{label} could not check the key (HTTP {code}); try again shortly")


async def check_key(name: str, value: str) -> None:
    """Raise CredentialError unless the provider accepts the key."""
    check = KEY_CHECKS[name]
    _require_plain(check.label, value)
    headers = {check.header: f"{check.prefix}{value}", **dict(check.extra)}
    _raise_for(check.label, await _get(check.label, check.url, headers))


async def check_keys(keys: Mapping[str, str | None]) -> dict[str, str | None]:
    """Check every key we know how to check. Returns name -> error, or None when valid."""
    names = [name for name in KEY_CHECKS if keys.get(name)]
    results = await asyncio.gather(
        *(check_key(name, keys[name] or "") for name in names), return_exceptions=True
    )
    errors: dict[str, str | None] = {}
    for name, result in zip(names, results, strict=True):
        if isinstance(result, BaseException) and not isinstance(result, CredentialError):
            raise result
        errors[name] = str(result) if result else None
    return errors


def gitlab_api_url(base_url: str | None) -> str:
    """Accept what people paste (https://gitlab.company.com) and return its API root."""
    if not base_url or not base_url.strip():
        return GITLAB_API_URL
    base = base_url.strip().rstrip("/")
    parts = urlsplit(base)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise CredentialError("GitLab URL must start with https:// and include a host")
    return base if base.endswith("/api/v4") else f"{base}/api/v4"


async def check_git_token(provider: str, token: str, base_url: str | None = None) -> dict[str, Any]:
    """Return the token owner's id, username and avatar, or raise CredentialError."""
    if provider == "github":
        label, url, headers = "GitHub", f"{GITHUB_API_URL}/user", {"Authorization": f"Bearer {token}"}
    elif provider == "gitlab":
        label, url, headers = "GitLab", f"{gitlab_api_url(base_url)}/user", {"PRIVATE-TOKEN": token}
    else:
        raise CredentialError(f"Unsupported Git provider: {provider}")
    _require_plain(label, token)
    resp = await _get(label, url, headers)
    _raise_for(label, resp)
    try:
        user = resp.json()
        return {
            "id": user["id"],
            "username": user["login" if provider == "github" else "username"],
            "avatar_url": user.get("avatar_url"),
        }
    except (ValueError, KeyError, TypeError) as exc:
        raise CredentialError(f"That URL did not answer like {label}; check the address") from exc
