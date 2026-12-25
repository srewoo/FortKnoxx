"""One user-supplied, OpenAI-compatible LLM endpoint (LiteLLM, OpenRouter, Portkey, ...).

The user gives a base URL and a key; ``list_models`` asks the endpoint what that
key can use. The model name goes out exactly as chosen: it is never mapped
through ``model_registry``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from llm.custom_responses import chat_text, error_text, has_error, is_html, model_ids
from services.target_guard import TargetGuardError, validate_target_url

ALLOW_PRIVATE_ENV = "FORTKNOXX_LLM_ALLOW_PRIVATE_URLS"
_LIST_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_TIMEOUT = httpx.Timeout(60.0, connect=10.0)
# Reasoning models can spend a small budget before writing any text.
_CHECK_MAX_TOKENS = 256
_MAX_MODELS = 5000

CUSTOM_PROVIDER = "custom"
CUSTOM_LABEL = "Custom API"


class EndpointError(ValueError):
    """The endpoint can't be used. The message is safe to show to the user."""


@dataclass(frozen=True)
class EndpointConfig:
    base_url: str
    api_key: str = field(repr=False)
    model: str = ""


def _private_allowed() -> bool:
    return os.environ.get(ALLOW_PRIVATE_ENV, "").lower() == "true"


def _reject_unroutable(host: str, port: int) -> None:
    """Private and loopback are fine here; metadata/link-local addresses never are."""
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise EndpointError(f"Could not resolve host {host!r}") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            raise EndpointError(f"Host {host!r} resolves to a blocked address")


def normalise_base_url(url: str) -> str:
    base = url.strip().rstrip("/").removesuffix("/chat/completions").rstrip("/")
    try:
        parts = urlsplit(base)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise EndpointError("API URL is not valid") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise EndpointError("API URL must start with https:// and include a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise EndpointError("API URL must not contain credentials, a query string or a fragment")
    return base


def guard_base_url(base_url: str) -> None:
    """SSRF guard, run on save and again before every call (DNS can change)."""
    parts = urlsplit(base_url)
    if _private_allowed():
        _reject_unroutable(parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80))
        return
    if parts.scheme != "https":
        raise EndpointError(
            f"API URL must use https. For an internal address, set {ALLOW_PRIVATE_ENV}=true on the server"
        )
    try:
        validate_target_url(base_url, allow_userinfo=True)
    except TargetGuardError as exc:
        raise EndpointError(
            f"API URL is unreachable or points to a private address. For an internal address, "
            f"set {ALLOW_PRIVATE_ENV}=true on the server"
        ) from exc


def _describe(resp: httpx.Response, config: EndpointConfig) -> str:
    code = resp.status_code
    detail = error_text(resp, config.api_key)
    suffix = f": {detail}" if detail else ""
    if code in (401, 403):
        return f"The API rejected this key{suffix}"
    if code == 402:
        return f"The account has no credit left{suffix}"
    if code == 404:
        return f"Nothing found at this address; check the API URL and model{suffix}"
    if code == 429:
        return f"The API is rate limiting this key; try again shortly{suffix}"
    if 300 <= code < 400:
        return "The API redirected the request; enter the final API URL"
    return f"The API returned HTTP {code}{suffix}"


def _adapt(payload: dict[str, Any], error: str) -> bool:
    """Drop or rename the parameter a reasoning model refused. False if nothing applies."""
    if "max_tokens" in payload and "max_completion_tokens" in error:
        payload["max_completion_tokens"] = payload.pop("max_tokens")
        return True
    if "temperature" in payload and "temperature" in error:
        del payload["temperature"]
        return True
    return False


def _host(config: EndpointConfig) -> str:
    return (urlsplit(config.base_url).hostname or "").lower()


def _auth(config: EndpointConfig) -> dict[str, str]:
    # Portkey reads "Authorization" as the upstream provider's key, not its own.
    if _host(config) == "api.portkey.ai":
        return {"x-portkey-api-key": config.api_key}
    return {"Authorization": f"Bearer {config.api_key}"}


async def _send(
    client: httpx.AsyncClient,
    config: EndpointConfig,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> httpx.Response:
    headers = {"Accept": "application/json", **_auth(config)}
    try:
        return await client.request(method, f"{config.base_url}{path}", headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        raise EndpointError("The API did not answer in time") from exc
    except httpx.HTTPError as exc:
        raise EndpointError("Could not connect to this API URL") from exc


def _unreadable(resp: httpx.Response, config: EndpointConfig, expected: str) -> EndpointError:
    if is_html(resp):
        return EndpointError("This URL returned a web page, not an API answer; check the API URL")
    detail = error_text(resp, config.api_key) if has_error(resp) else ""
    return EndpointError(
        f"Unexpected answer: {detail or f'not {expected}; check the API URL (it often ends in /v1)'}"
    )


def _model_page(resp: httpx.Response, config: EndpointConfig) -> tuple[list[str | None], int]:
    """One page of model ids, and how many the API says there are in total."""
    if resp.status_code != 200:
        raise EndpointError(_describe(resp, config))
    page = None if has_error(resp) else model_ids(resp)
    if page is None:
        raise _unreadable(resp, config, "a model list")
    return page


async def list_models(config: EndpointConfig, client: httpx.AsyncClient | None = None) -> list[str]:
    """Model ids this key can use, sorted. Raises EndpointError with a user-safe message."""
    await asyncio.to_thread(guard_base_url, config.base_url)
    # OpenRouter's /models is a public catalogue; /models/user needs the key.
    path = "/models/user" if _host(config) == "openrouter.ai" else "/models"
    async with client or httpx.AsyncClient(timeout=_LIST_TIMEOUT) as http:
        items, total = _model_page(await _send(http, config, "GET", path), config)
        # Portkey returns 500 at a time and reports the total. Stop on a page
        # with nothing new, in case an API ignores the offset.
        while len(items) < min(total, _MAX_MODELS):
            query = f"?limit={_MAX_MODELS}&offset={len(items)}"
            page, _ = _model_page(await _send(http, config, "GET", path + query), config)
            if not set(page) - set(items):
                break
            items += page
    return sorted({i for i in items if i}, key=str.lower)[:_MAX_MODELS]


async def chat(
    config: EndpointConfig,
    messages: list[dict[str, Any]],
    *,
    max_tokens: int,
    temperature: float | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """One chat completion. Raises EndpointError with a user-safe message."""
    await asyncio.to_thread(guard_base_url, config.base_url)
    payload: dict[str, Any] = {"model": config.model, "messages": messages, "stream": False}
    payload["max_tokens"] = max_tokens
    if temperature is not None:
        payload["temperature"] = temperature
    async with client or httpx.AsyncClient(timeout=_TIMEOUT) as http:
        resp = await _send(http, config, "POST", "/chat/completions", payload)
        while resp.status_code == 400 and _adapt(payload, resp.text):
            resp = await _send(http, config, "POST", "/chat/completions", payload)
    if resp.status_code != 200:
        raise EndpointError(_describe(resp, config))
    # Some gateways report an upstream failure inside a 200 response.
    text = None if has_error(resp) else chat_text(resp)
    if text is None:
        raise _unreadable(resp, config, "a chat completion")
    return text


async def complete(
    config: EndpointConfig,
    messages: list[dict[str, Any]],
    system_message: str | None,
    temperature: float,
    max_tokens: int,
) -> str:
    """The orchestrator's entry point. Always the saved model: that is the one that was checked."""
    system = [{"role": "system", "content": system_message}] if system_message else []
    text = await chat(config, system + messages, max_tokens=max_tokens, temperature=temperature)
    if not text:
        raise EndpointError("The API returned an empty answer")
    return text


async def check_endpoint(config: EndpointConfig, client: httpx.AsyncClient | None = None) -> None:
    """Prove URL, key and model together with one tiny completion."""
    messages = [{"role": "user", "content": "Reply with OK."}]
    await chat(config, messages, max_tokens=_CHECK_MAX_TOKENS, client=client)
