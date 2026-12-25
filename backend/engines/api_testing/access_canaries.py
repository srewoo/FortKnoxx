"""Planting a marked record per test user, and judging who may have been meant to see it."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import httpx

from engines.api_testing import canary as canary_mod
from engines.api_testing.checks import bl_write
from engines.api_testing.context import ContextEngine
from engines.api_testing.http import add_observer
from engines.api_testing.identities import IdentitySession
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.shared_content import MAYBE_LISTED

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from engines.api_testing.access_runner import AccessRunConfig


async def seed_canaries(
    cfg: AccessRunConfig,
    sessions: dict[str, IdentitySession],
    engine: ContextEngine,
    client: httpx.AsyncClient,
) -> canary_mod.CanaryRegistry | None:
    """Give each test user a marked object to own (never on production): a known cross-user read target."""
    if not cfg.seed_canaries or cfg.is_production:
        return None
    registry = canary_mod.CanaryRegistry()
    registry.privileged = {n for n in sessions if sessions[n].identity.role == "admin"}
    add_observer(client, registry)
    base = cfg.base_url.rstrip("/")
    writable = bl_write.writable_collections(cfg.routes)
    for name in [n for n, s in sessions.items() if not s.is_anonymous]:
        await sessions[name].ensure()
        for coll in engine.capped("collections to plant a test record in", writable, 5):
            try:
                seeded = await canary_mod.seed(registry, sessions[name], base + "/" + coll.lstrip("/"))
            except SessionUnavailable as exc:
                logger.warning("canary seeding stopped: %s", exc)
                break
            if seeded is not None:
                engine.add_id(name, sessions[name].identity.user_id, 0)
                engine._claim(collection_in(cfg, seeded), seeded.rid, name, "created_by", 0.9)
    return registry


def collection_in(cfg: AccessRunConfig, seeded: canary_mod.Seeded) -> str:
    return seeded.collection_url.replace(cfg.base_url.rstrip("/"), "")


def doubt(cfg: AccessRunConfig, engine: ContextEngine, seeded: canary_mod.Seeded, reader: str) -> str | None:
    """Why ``reader`` seeing a planted value may be intended; None drops it (a declared admin's read)."""
    if how := engine.privileged.get(reader):
        return None if how.startswith("declared") else f"'{reader}' is an administrator ({how})."
    resource = engine.resources.get((collection_in(cfg, seeded), seeded.rid))
    if resource is None or resource.private is None:
        return "nothing shows the object is private to its owner."
    if not resource.private:
        return "the application lists the object to other users, so it may be shared by design."
    return MAYBE_LISTED if resource.maybe_listed else ""
