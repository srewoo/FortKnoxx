"""The request builder for one live scan (ADR-023): made only when every rule allows it.

Experimental and off unless ``FORTKNOXX_EXPERIMENTAL`` names ``request_builder``.
A target that the repository has not labelled as development or staging gets
no built request, whatever the flag says.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from engines.api_testing import built
from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.safety import refuses_target
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Sender
from engines.api_testing.context import natural_keys
from engines.api_testing.created import created_by
from engines.api_testing.egress import cleanup_window
from engines.feature_tiers import experimental_enabled
from services.request_shapes import load_overrides, load_shapes, record_attempts

logger = logging.getLogger(__name__)

FEATURE = "request_builder"
OFF = "the request builder is switched off"
NOT_LABELLED = "the target is not labelled as development or staging, so no request is built for it"
NO_SHAPES = "nothing is known about what this application's routes accept"


def _cipher() -> Any:
    """None when no key is configured: stored request overrides are then not used."""
    try:
        from engines.api_testing.credential_store import FernetCipher

        return FernetCipher()
    except Exception as exc:  # noqa: BLE001 - overrides are optional; the scan says they were left out
        logger.warning("request overrides are not used: %s", type(exc).__name__)
        return None


async def attach(
    db: Any, client: httpx.AsyncClient, *, repo_id: str, base_url: str, routes: list[tuple[str, str]]
) -> dict[str, Any]:
    """Puts a factory on the scan's ledger when one may be used. Returns why not, or ``{}``."""
    if not experimental_enabled(FEATURE):
        return {"status": "off", "reason": OFF}
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0, "target_environment": 1}) or {}
    environment = repo.get("target_environment")
    if refuses_target(environment):
        return {"status": "not_used", "reason": NOT_LABELLED}
    shapes = await load_shapes(db, repo_id)
    if not shapes:
        return {"status": "not_used", "reason": NO_SHAPES}
    overrides = await load_overrides(db, repo_id, _cipher())
    catalog = Catalog(base_url, shapes, routes=routes, overrides=overrides)
    sender = Sender(base_url, natural_keys=natural_keys(t for _, t in routes))
    created_by(client).factory = SchemaFactory(catalog, sender, environment=environment)
    return {}


async def finish(db: Any, client: httpx.AsyncClient, *, repo_id: str, scan_id: str) -> dict[str, Any]:
    """Removes what the builder created for its own needs, stores what it did, and reports it."""
    ledger = created_by(client)
    factory, ledger.factory = ledger.factory, None
    if factory is None:
        return {}
    with cleanup_window():
        try:
            left = await factory.cleanup()
        except Exception as exc:  # noqa: BLE001 - a failed cleanup is reported, never hidden
            logger.warning("request builder cleanup failed for scan %s: %s", scan_id, type(exc).__name__)
            left = ["the objects the request builder created could not be checked for removal"]
    try:
        await record_attempts(db, repo_id, scan_id, factory.records)
    except Exception as exc:  # noqa: BLE001 - the summary below still says what happened
        logger.warning("request attempts not stored for scan %s: %s", scan_id, type(exc).__name__)
    return {"status": "used", **built.report(factory, left)}
