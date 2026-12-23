"""Discovery pass that feeds the context engine (task 3.1).

GETs every parameter-free GET route (collections, ``/me``) as each identity,
then each owned item once as its owner, so the context engine sees
listings, owner fields and the identities' own ids. Bounded and read-only.
"""

from __future__ import annotations

import base64
import json
from urllib.parse import urljoin

from engines.api_testing.context import ContextEngine, collection_of
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.safe_get import is_safe_to_open

_ID_CLAIMS = ("sub", "id", "user_id", "userId", "uid", "email")
MAX_DISCOVERY_REQUESTS = 300


def jwt_self_values(session: IdentitySession) -> list[str]:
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
    return [str(s[k]) for s in scopes for k in _ID_CLAIMS if isinstance(s, dict) and s.get(k) not in (None, "")]


async def explore(engine: ContextEngine, sessions: dict[str, IdentitySession], base_url: str,
                  routes: list[tuple[str, str]]) -> int:
    """Populate ``engine``; returns the number of requests sent."""
    base = base_url.rstrip("/") + "/"
    sent = 0
    users = {n: s for n, s in sessions.items() if not s.is_anonymous}
    for name, session in users.items():
        await session.ensure()
        engine.add_self(name, session.identity.user_id, *jwt_self_values(session))
    flat = sorted({t for m, t in routes if m in ("GET", "ANY") and "{" not in t and is_safe_to_open(t)},
                  key=lambda t: (not engine_self_like(t), t))
    with attack_context("discovery"):
        for template in flat:
            for name, session in users.items():
                if sent >= MAX_DISCOVERY_REQUESTS:
                    return sent
                resp = await session.send(Exchange("GET", urljoin(base, template.lstrip("/"))))
                sent += 1
                engine.observe(name, "GET", template, template, resp.status_code, resp.text)
        sent += await _visit_owned_items(engine, users, base, routes, MAX_DISCOVERY_REQUESTS - sent)
    engine.finalize()
    return sent


def engine_self_like(template: str) -> bool:
    from engines.api_testing.context import SELF_PATHS

    return bool(SELF_PATHS.search(template))


async def _visit_owned_items(engine: ContextEngine, users: dict[str, IdentitySession], base: str,
                             routes: list[tuple[str, str]], budget: int) -> int:
    items = sorted({t for m, t in routes if m in ("GET", "ANY") and t.count("{") == 1 and t.rstrip("/").endswith("}")
                    and is_safe_to_open(t)})
    sent = 0
    for template in items:
        collection = collection_of(template)
        for res in [r for r in engine.resources.values() if r.collection == collection][:3]:
            session = users.get(res.owner)
            if session is None or sent >= budget:
                continue
            path = template[: template.rindex("{")] + res.rid
            resp = await session.send(Exchange("GET", urljoin(base, path.lstrip("/"))))
            sent += 1
            engine.observe(res.owner, "GET", template, path, resp.status_code, resp.text)
    return sent
