"""Who a GraphQL application says is asking: the only whoami a GraphQL-only one has.

Queries only, never a mutation. Proof is an id that the session gets and a visitor does not.
"""

from __future__ import annotations

from dataclasses import replace
from urllib.parse import urlsplit

import httpx

from engines.api_testing.auth_material import AuthMaterial
from engines.api_testing.identities import IdentitySession
from engines.api_testing.login_evidence import visit
from engines.api_testing.login_identity import is_guest
from engines.api_testing.login_signals import json_of, undecided
from engines.api_testing.session_probe import Probe
from engines.api_testing.verify_context import VerifyContext

_WHO_AM_I = ("me", "viewer", "currentUser")


def _names(resp: httpx.Response, field: str) -> bool:
    doc = json_of(resp)
    data = doc.get("data") if isinstance(doc, dict) else None
    who = data.get(field) if isinstance(data, dict) else None
    return resp.is_success and isinstance(who, dict) and who.get("id") not in (None, "") and not is_guest(who)


async def _ask(session: IdentitySession, material: AuthMaterial, url: str, field: str) -> Probe | None:
    """The visitor is asked before and after, so a one-off refusal proves nothing."""
    query = f"{{ {field} {{ id }} }}"
    before = await visit(session, url, material, query)
    mine = await session.fetch(url, query)
    if undecided(mine) or not _names(mine, field):
        return None
    visitors = [*before, *await visit(session, url, material, query)]
    if any(undecided(v) or _names(v, field) for v in visitors):
        return None
    return replace(Probe.seen(session.identity, url, mine, visitors[0]), query=query)


async def graphql_probe(session: IdentitySession, material: AuthMaterial, ctx: VerifyContext) -> Probe | None:
    for url in ctx.graphql_urls:
        if not ctx.in_scope(urlsplit(url).path or "/"):
            continue
        for field in _WHO_AM_I:
            try:
                probe = await _ask(session, material, url, field)
            except httpx.HTTPError:
                continue
            if probe:
                return probe
    return None
