"""Test identities and the identity-swap primitive (PRD F5, task 2.1).

* ``IdentitySession`` holds one test user's auth material, logs in lazily,
  refreshes on JWT ``exp`` and on a 401 *after* an earlier success (a 401 on
  the first try means the request is forbidden, not that the token expired).
* ``swap(exchange, to)`` replays a request as another identity: it strips
  **all** auth material (Authorization, cookies, CSRF and API-key headers,
  plus every header the source identity's material set) and keeps method,
  path, query and body unchanged.
* ``anonymous(exchange)`` is the same strip with nothing added back.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

import httpx
from pydantic import TypeAdapter

from engines.api_testing.ledger import attack_context
from engines.api_testing.recipes import AuthMaterial, LoginFailed, Recipe, login

AUTH_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key", "x-auth-token",
    "x-access-token", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-session-token",
})
_RECIPE = TypeAdapter(Recipe)


def parse_recipe(raw: dict[str, Any]) -> Any:
    """Validate a recipe dict at the boundary (unknown fields rejected)."""
    return _RECIPE.validate_python(raw)


@dataclass(frozen=True)
class Exchange:
    """A request to replay. ``cookies`` are separate so swaps can replace them."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    json: Any = None
    content: bytes | None = None

    def to_request_kwargs(self) -> dict[str, Any]:
        headers = dict(self.headers)
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        kwargs: dict[str, Any] = {"headers": headers}
        if self.json is not None:
            kwargs["json"] = self.json
        elif self.content is not None:
            kwargs["content"] = self.content
        return kwargs


def _strip(exchange: Exchange, extra: set[str]) -> Exchange:
    drop = AUTH_HEADERS | {h.lower() for h in extra}
    kept = {k: v for k, v in exchange.headers.items() if k.lower() not in drop}
    return replace(exchange, headers=kept, cookies={})


def anonymous(exchange: Exchange, source: AuthMaterial | None = None) -> Exchange:
    return _strip(exchange, set(source.headers) if source else set())


def swap(exchange: Exchange, to: AuthMaterial, source: AuthMaterial | None = None) -> Exchange:
    """``exchange`` as identity ``to``; none of the source identity's material survives."""
    bare = _strip(exchange, set(source.headers) if source else set())
    return replace(bare, headers={**bare.headers, **to.headers}, cookies=dict(to.cookies))


@dataclass
class Identity:
    name: str
    role: str = "user"  # user | admin | anonymous
    recipe: Any = None  # validated recipe model; None for anonymous
    user_id: str | None = None  # optional hint; ownership facts come from responses
    static_material: AuthMaterial | None = None  # pre-issued auth (per-scan auth_config)


class IdentitySession:
    """Auth material for one identity, with lazy login and bounded refresh."""

    def __init__(self, identity: Identity, client: httpx.AsyncClient,
                 clock: Callable[[], float] = time.time) -> None:
        self.identity, self.client, self.clock = identity, client, clock
        self.material: AuthMaterial | None = None
        self.had_success = False
        self.refreshes = 0

    @property
    def is_anonymous(self) -> bool:
        return self.identity.recipe is None and self.identity.static_material is None

    @property
    def can_refresh(self) -> bool:
        return self.identity.recipe is not None

    async def ensure(self) -> AuthMaterial:
        if self.identity.static_material is not None:
            return self.identity.static_material
        if self.is_anonymous:
            return AuthMaterial()
        if self.material is None or self.material.is_expired(self.clock()):
            self.material = await login(self.identity.recipe, self.client)
        return self.material

    async def send(self, exchange: Exchange) -> httpx.Response:
        """Send ``exchange`` as this identity; refresh once on a 401 after a prior success."""
        material = await self.ensure()
        resp = await self._send(swap(exchange, material))
        if resp.status_code == 401 and self.had_success and self.can_refresh and self.refreshes < 3:
            self.refreshes += 1
            try:
                self.material = await login(self.identity.recipe, self.client)
            except LoginFailed:
                return resp
            resp = await self._send(swap(exchange, self.material))
        if resp.status_code < 400:
            self.had_success = True
        return resp

    async def _send(self, exchange: Exchange) -> httpx.Response:
        with attack_context(identity=self.identity.name):
            return await self.client.request(exchange.method, exchange.url, **exchange.to_request_kwargs())


def identity_from_auth_config(name: str, cfg: dict[str, Any] | None, role: str = "user") -> Identity:
    """Adapt a per-scan ``auth_config`` (bearer_token / cookie / headers / user_id) to an Identity."""
    if not cfg:
        return Identity(name=name, role="anonymous")
    if isinstance(cfg.get("identity"), Identity):  # a saved test user, who can log in again
        return replace(cfg["identity"], name=name, role=role)
    headers: dict[str, str] = {}
    if cfg.get("bearer_token"):
        headers["Authorization"] = f"Bearer {cfg['bearer_token']}"
    if isinstance(cfg.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in cfg["headers"].items()})
    cookies = {}
    for pair in str(cfg.get("cookie") or "").split(";"):
        if "=" in pair:
            key, value = pair.split("=", 1)
            cookies[key.strip()] = value.strip()
    material = AuthMaterial(headers=headers, cookies=cookies)
    return Identity(name=name, role=role, static_material=material,
                    user_id=str(cfg["user_id"]) if cfg.get("user_id") is not None else None)
