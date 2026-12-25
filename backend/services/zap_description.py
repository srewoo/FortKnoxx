"""What ZAP may do to a target beyond reading it (ADR-021).

ZAP requests every operation of an imported API description, DELETE included,
submits the POST forms its spider finds and clicks through the UI, even in its
passive mode. All of that needs proof of control, and on production an approval
that names ``dast_write``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from services import target_ownership
from services.api_specs import spec_file
from services.live_policy import DAST_WRITE
from services.production_targets import targets_production

READ_ONLY = (
    "ZAP only read the target: it submitted no forms, clicked nothing and imported no API description, so "
    "operations reached only that way were not tested. Those send writes, which needs proof of control of "
    "the target and, on production, an approval naming dast_write."
)


async def description_for_zap(
    db: Any,
    repo_id: str,
    target_url: str,
    production_steps: Sequence[str],
    *,
    served: str | None,
    repo_path: str | None,
    full: bool,
) -> tuple[str | None, bool]:
    """``(description, may_write)``; when ``may_write`` is False ZAP must only read the target."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {}
    production = bool(repo) and await targets_production(db, repo, target_url)
    if production and DAST_WRITE not in production_steps:
        return None, False
    if await asyncio.to_thread(target_ownership.status, repo, target_url) == "unverified":
        return None, False
    # The repository's own file when the application serves none, and only where writes are expected.
    return served or (spec_file(repo_path) if full and not production else None), True
