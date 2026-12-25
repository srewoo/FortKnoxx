"""Discovery pass that feeds the context engine (task 3.1).

GETs every parameter-free GET route (collections, ``/me``) as each identity,
then each owned item once as its owner, so the context engine sees
listings, owner fields and the identities' own ids. Bounded and read-only.
"""

from __future__ import annotations

import base64
import json
import logging
from urllib.parse import urljoin

import httpx

from engines.api_testing.context import ContextEngine, collection_of
from engines.api_testing.identities import Exchange, IdentitySession, OutOfScope
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.safe_get import is_safe_to_open

logger = logging.getLogger(__name__)
_ID_CLAIMS = ("sub", "id", "user_id", "userId", "uid", "email")
MAX_DISCOVERY_REQUESTS = 300


def _claims(session: IdentitySession) -> list[tuple[str, str]]:
    material = session.material or session.identity.static_material
    token = ((material.headers if material else {}).get("Authorization") or "").removeprefix("Bearer ")
    parts = token.split(".")
    if len(parts) != 3:
        return []
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return []
    scopes = [claims, claims.get("data") if isinstance(claims.get("data"), dict) else {}]
    return [(k, str(s[k])) for s in scopes for k in _ID_CLAIMS if isinstance(s, dict) and s.get(k) not in (None, "")]


def jwt_self_values(session: IdentitySession) -> list[str]:
    return [value for _, value in _claims(session)]


def jwt_ids(session: IdentitySession) -> list[tuple[str, int]]:
    """Token claims that can be the user's id, with how far to trust each (see ``ContextEngine.add_id``)."""
    return [
        (value, 4 if claim == "sub" else 2)
        for claim, value in _claims(session)
        if claim != "email" and "@" not in value
    ]


async def explore(engine: ContextEngine, sessions: dict[str, IdentitySession], base_url: str,
                  routes: list[tuple[str, str]]) -> int:
    """Populate ``engine``; returns the number of requests sent."""
    base = base_url.rstrip("/") + "/"
    sent = 0
    users = {n: s for n, s in sessions.items() if not s.is_anonymous}
    for name, session in users.items():
        await session.ensure()
        engine.add_id(name, session.identity.user_id, 0)
        engine.add_self(name, *jwt_self_values(session))
        for value, rank in jwt_ids(session):
            engine.add_id(name, value, rank)
        if session.identity.role == "admin":
            engine.privileged[name] = "declared as an administrator"
    flat = sorted({t for m, t in routes if m in ("GET", "ANY") and "{" not in t and is_safe_to_open(t)},
                  key=lambda t: (not engine_self_like(t), t))
    with attack_context("discovery"):
        wanted = [(template, name) for template in flat for name in users]
        for template, name in engine.capped("discovery requests", wanted, MAX_DISCOVERY_REQUESTS):
            sent += 1
            await _open(engine, name, users[name], base, template, template)
        sent += await _visit_owned_items(engine, users, base, routes, MAX_DISCOVERY_REQUESTS - sent)
    engine.finalize()
    return sent


async def _open(engine: ContextEngine, name: str, session: IdentitySession, base: str, template: str,
                path: str) -> None:
    """One read-only GET. A request that gets no answer is noted; the pass carries on."""
    try:
        resp = await session.send(Exchange("GET", urljoin(base, path.lstrip("/"))))
    except (OutOfScope, SessionUnavailable):
        return  # an identity's state and reason are reported with the results
    except httpx.HTTPError as exc:
        logger.warning("discovery GET %s as %s got no answer: %s", path, name, type(exc).__name__)
        engine.unanswered.append(f"GET {path} as {name}: {type(exc).__name__}")
        return
    engine.observe(name, "GET", template, path, resp.status_code, resp.text)


def engine_self_like(template: str) -> bool:
    from engines.api_testing.context import SELF_PATHS

    return bool(SELF_PATHS.search(template))


async def _visit_owned_items(engine: ContextEngine, users: dict[str, IdentitySession], base: str,
                             routes: list[tuple[str, str]], budget: int) -> int:
    items = sorted({t for m, t in routes if m in ("GET", "ANY") and t.count("{") == 1 and t.rstrip("/").endswith("}")
                    and is_safe_to_open(t)})
    wanted = []
    for template in items:
        collection = collection_of(template)
        known = [r for r in engine.resources.values() if r.collection == collection]
        for res in engine.sample("objects of a route", known, 3):
            if res.owner in users:
                wanted.append((template, res.owner, template[: template.rindex("{")] + res.rid))
    sent = 0
    for template, owner, path in engine.capped("discovery requests", wanted, max(0, budget)):
        sent += 1
        await _open(engine, owner, users[owner], base, template, path)
    return sent
