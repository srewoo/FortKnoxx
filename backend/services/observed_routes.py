"""Store what a crawl saw as routes, one per method and template, replaced on each crawl."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Any

from engines.api_testing.browser.events import CrawlRequest
from services.api_catalog import OBSERVED

_MAX_ROUTES = 500
_STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot)$", re.IGNORECASE)


def as_routes(requests: Sequence[CrawlRequest], templatize: Callable[[str], str]) -> list[dict[str, Any]]:
    """Addresses held back for their name are left out: no probe may be led to open them. So are static files."""
    routes: dict[tuple[str, str], dict[str, Any]] = {}
    for seen in requests:
        if seen.held == "side_effect_name" or seen.method in ("HEAD", "OPTIONS") or _STATIC.search(seen.path):
            continue
        key = (seen.method, templatize(seen.path)[:512])
        if key not in routes and len(routes) >= _MAX_ROUTES:
            continue
        route = routes.setdefault(key, {"method": key[0], "template": key[1], "identities": [],
                                        "query_names": [], "body_fields": {}, "held": seen.held})  # fmt: skip
        route["identities"] = sorted({*route["identities"], seen.identity})
        route["query_names"] = sorted({*route["query_names"], *(n[:128] for n in seen.query_names)})[:50]
        route["body_fields"] = dict(list({**route["body_fields"], **seen.body_fields}.items())[:50])
    return list(routes.values())


async def store(db: Any, repo_id: str, routes: list[dict[str, Any]]) -> None:
    await db[OBSERVED].delete_many({"repo_id": repo_id})
    if routes:
        await db[OBSERVED].insert_many([{**route, "repo_id": repo_id} for route in routes])
