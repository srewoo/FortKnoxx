"""Test identities and the identity-swap primitive (PRD F5, task 2.1).

* ``IdentitySession`` holds one test user's auth material, logs in lazily,
  refreshes on JWT ``exp`` and on a 401 *after* an earlier success (a 401 on
  the first try means the request is forbidden, not that the token expired).
  A session that ``verify_login`` checked is also watched for the other ways
  of being signed out (``session_health``) and refuses to send once lost.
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

from engines.api_testing import session_health
from engines.api_testing.auth_material import AUTH_HEADERS
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_state import LoginRecord, SessionUnavailable, is_cleaning, note_use
from engines.api_testing.recipes import AuthMaterial, LoginFailed, Recipe, login
from engines.api_testing.session_probe import Probe

_RECIPE = TypeAdapter(Recipe)
_ADMIN_ROLES = frozenset(("admin", "administrator", "superadmin", "superuser", "sysadmin", "root"))


def _is_admin_role(role: object) -> bool:
    """However it is spelled: an administrator taken for a user turns their rights into findings."""
    return "".join(c for c in str(role or "").lower() if c.isalpha()) in _ADMIN_ROLES


class OutOfScope(httpx.RequestError):
    """The run's scope excludes this address; nothing was sent."""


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
    secret_headers: frozenset[str] = frozenset()  # the identity's own header names, lower case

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
    secret = frozenset(name.lower() for name in to.headers)
    return replace(bare, headers={**bare.headers, **to.headers}, cookies=dict(to.cookies), secret_headers=secret)


@dataclass
class Identity:
    name: str
    role: str = "user"  # user | admin | anonymous
    recipe: Any = None  # validated recipe model; None for anonymous
    user_id: str | None = None  # optional hint; ownership facts come from responses
    static_material: AuthMaterial | None = None  # pre-issued auth (per-scan auth_config)
    label: str = ""  # the saved test user's own name; ``name`` is its part in the scan
    declared_role: str = ""  # the role the team gave this user (ADR-024); ``role`` is its part in the scan
    app_tenant: str | None = None  # the tested application's tenant, never FortKnoxx's own
    login: LoginRecord = field(default_factory=LoginRecord)


class IdentitySession:
    """Auth material for one identity, with lazy login and bounded refresh."""

    def __init__(
        self, identity: Identity, client: httpx.AsyncClient, clock: Callable[[], float] = time.time
    ) -> None:
        self.identity, self.client, self.clock = identity, client, clock
        self.had_success = identity.login.material is not None  # an inherited login that ended is renewed
        self.refreshes = 0
        self.tried: set[str] = set()  # addresses already considered as a probe
        self.allows: Callable[[str], bool] | None = None  # the run's scope, applied to every address

    @property
    def material(self) -> AuthMaterial | None:
        return self.identity.login.material

    @material.setter
    def material(self, value: AuthMaterial) -> None:
        self.identity.login.renew(value)

    @property
    def probe(self) -> Probe | None:
        return self.identity.login.probe

    @probe.setter
    def probe(self, value: Probe | None) -> None:
        self.identity.login.probe = value

    @property
    def is_anonymous(self) -> bool:
        return self.identity.recipe is None and self.identity.static_material is None

    @property
    def can_refresh(self) -> bool:
        return self.identity.recipe is not None

    @property
    def login_record(self) -> LoginRecord:
        return self.identity.login

    @property
    def display_name(self) -> str:
        return self.identity.label or self.identity.name

    async def ensure(self) -> AuthMaterial:
        if self.identity.static_material is not None:
            return self.identity.static_material
        if self.is_anonymous:
            return AuthMaterial()
        if self.material is None or self.material.is_expired(self.clock()):
            self.material = await login(self.identity.recipe, self.client)
        return self.material

    async def log_in_again(self) -> AuthMaterial:
        return await login(self.identity.recipe, self.client)

    async def resend(self, exchange: Exchange) -> httpx.Response:
        """``exchange`` once more with the current material, without session handling."""
        return await self._send(swap(exchange, await self.ensure()))

    async def fetch(self, url: str, query: str | None = None) -> httpx.Response:
        """A read with the current material, without session handling. ``query``: a GraphQL query."""
        asked = Exchange("POST", url, json={"query": query}) if query else Exchange("GET", url)
        return await self._send(swap(asked, await self.ensure()))

    async def send(self, exchange: Exchange) -> httpx.Response:
        """Send ``exchange`` as this identity, logging in again when the session ended."""
        if self.allows is not None and not self.allows(exchange.url):
            raise OutOfScope(f"{exchange.method} {exchange.url} is outside this run's scope")
        note_use(self)
        record = self.login_record
        if record.blocked and not is_cleaning():
            raise SessionUnavailable(record.skip_reason(self.display_name))
        material = await self._material_to_send()
        resp = await self._send(swap(exchange, material))
        if is_cleaning() and record.state is not None:
            resp = await session_health.resend_for_cleanup(self, exchange, resp)
        elif record.state == "verified":
            resp = await self._keep_alive(exchange, resp)
        elif resp.status_code == 401:
            resp = await self._retry_after_401(exchange, resp)
        if resp.status_code < 400:
            self.had_success = True
        return resp

    async def _material_to_send(self) -> AuthMaterial:
        try:
            return await self.ensure()
        except (LoginFailed, httpx.HTTPError) as exc:
            if self.login_record.state != "verified":
                raise
            session_health.give_up(self, "logging in again did not restore it")
            raise SessionUnavailable(self.login_record.skip_reason(self.display_name)) from exc

    async def _keep_alive(self, exchange: Exchange, resp: httpx.Response) -> httpx.Response:
        restored = await session_health.lost_and_restored(self, resp, exchange.method, exchange.url)
        if restored is False:
            raise SessionUnavailable(self.login_record.skip_reason(self.display_name))
        if restored:
            return await self._send(swap(exchange, await self.ensure()))
        if self.probe is None and exchange.method == "GET" and resp.is_success:
            await session_health.learn(self, exchange.url, resp)
        return resp

    async def _retry_after_401(self, exchange: Exchange, resp: httpx.Response) -> httpx.Response:
        if not (self.had_success and self.can_refresh and self.refreshes < session_health.MAX_REFRESHES):
            return resp
        self.refreshes += 1
        try:
            self.material = await self.log_in_again()
        except LoginFailed:
            return resp
        return await self._send(swap(exchange, self.material))

    async def still_logged_in(self) -> bool:
        """False when the session had ended or could not be confirmed (restored if it can be)."""
        if self.is_anonymous or self.login_record.state != "verified":
            return True
        state = await session_health.alive(self)
        if state is None:
            return False  # nothing to ask for: an application may answer a logout with 200
        if not state:
            await session_health.restore(self)
        return state

    async def _send(self, exchange: Exchange) -> httpx.Response:
        with attack_context(identity=self.identity.name):
            return await self.client.request(exchange.method, exchange.url, **exchange.to_request_kwargs())


def identity_from_auth_config(name: str, cfg: dict[str, Any] | None, role: str = "user") -> Identity:
    """Adapt a per-scan ``auth_config`` (bearer_token / cookie / headers / user_id) to an Identity."""
    if not cfg:
        return Identity(name=name, role="anonymous")
    if isinstance(cfg.get("identity"), Identity):  # a saved test user, who can log in again
        saved = cfg["identity"]  # an administrator stays one in whatever seat it is given
        role = "admin" if _is_admin_role(saved.role) else role
        declared = saved.declared_role or saved.role
        return replace(saved, name=name, role=role, label=saved.label or saved.name, declared_role=declared)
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
    role = "admin" if _is_admin_role(cfg.get("role")) else role
    # Kept on the config so every later session of this scan knows how the login turned out.
    return Identity(name=name, role=role, static_material=material, login=cfg.setdefault("login_record", LoginRecord()),
                    user_id=str(cfg["user_id"]) if cfg.get("user_id") is not None else None)
