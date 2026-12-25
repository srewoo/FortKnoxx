"""DAST-orchestrator support for live API tests (tasks 1.1, 2.3, 2.6).

Kept out of ``services/dast_orchestrator.py``, which is already over the
size limit: the guarded per-scan client, the request ledger lifecycle and
the Schemathesis identity list.
"""

from __future__ import annotations

import logging
import os
from typing import Any
from urllib.parse import urlparse

import httpx

from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.ledger import ATTACK_CLASSES, RequestLedger
from engines.api_testing.safe_get import is_safe_to_open
from services.api_catalog import known_routes, record_harvested
from services.coverage_ledger import persist_route_coverage, route_coverage_report
from services.production_targets import targets_production

logger = logging.getLogger(__name__)


def _build_auth_headers(auth_config: dict[str, Any] | None) -> dict[str, str]:
    if not auth_config:
        return {}
    headers: dict[str, str] = {}
    if auth_config.get("bearer_token"):
        headers["Authorization"] = f"Bearer {auth_config['bearer_token']}"
    if auth_config.get("cookie"):
        headers["Cookie"] = str(auth_config["cookie"])
    if isinstance(auth_config.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in auth_config["headers"].items()})
    return headers


def probe_rate() -> int:
    """Requests per second to one target: 20 unless FORTKNOXX_DAST_RATE_PER_S (1-500) says otherwise."""
    raw = os.environ.get("FORTKNOXX_DAST_RATE_PER_S", "")
    return min(500, max(1, int(raw))) if raw.isdigit() else 20


def scan_http_client(
    scan_id: str, target_url: str, *, allow_private: bool, ledger: RequestLedger | None = None
) -> httpx.AsyncClient:
    """Guarded client for one scan: only the target host, pinned DNS, rate-limited, marked."""
    host = (urlparse(target_url).hostname or "").lower()
    policy = EgressPolicy(
        scan_id=scan_id,
        allowed_hosts={host},
        allow_private=allow_private,
        rate_per_s=probe_rate(),
        burst=probe_rate(),
    )
    return build_client(policy, ledger=ledger)


async def new_request_ledger(db: Any, repo_id: str) -> RequestLedger:
    try:
        return RequestLedger(known_templates=[t for _, t in await known_routes(db, repo_id)])
    except Exception as exc:  # noqa: BLE001 — coverage bookkeeping never fails a scan
        logger.warning("route inventory unavailable for ledger: %s", exc)
        return RequestLedger()


TARGET_LOST = (
    "The target stopped answering during the scan (several requests in a row got no answer). Checks made while "
    "it was down could not run, so finding nothing there does not mean it is safe. Run the scan again."
)


async def record_route_coverage(
    db: Any,
    repo_id: str,
    scan_id: str,
    request_ledger: RequestLedger,
    harvested: list[str],
    into: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Persist what this scan sent and report what was never tested (task 2.3).

    ``into``: the scan's coverage ledger; marked incomplete when the target was lost on the way.
    """
    if into is not None and request_ledger.target_lost:
        into["scan_completeness"] = "PARTIAL"
        into.setdefault("scanners_failed_or_skipped", []).append(
            {"name": "Target", "status": "failed", "duration_ms": 0, "findings_count": 0, "error": TARGET_LOST}
        )
    try:
        await record_harvested(db, repo_id, harvested)
        await persist_route_coverage(db, repo_id, scan_id, request_ledger.snapshot())
        return await route_coverage_report(
            db, repo_id, await known_routes(db, repo_id), attack_classes=ATTACK_CLASSES
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("route coverage not recorded for scan %s: %s", scan_id, exc)
        return None


async def protected_candidates(db: Any, repo_id: str, found: list[str], limit: int = 40) -> list[str]:
    """Addresses to look for a login-protected one among: those found live, then the known parameter-free GET routes."""
    try:
        known = [t for m, t in await known_routes(db, repo_id) if m in ("GET", "ANY") and "{" not in t]
    except Exception as exc:  # noqa: BLE001 - the inventory is a help here, not a need
        logger.warning("known routes unavailable for the token checks: %s", exc)
        known = []
    safe = [t for t in sorted(known) if is_safe_to_open(t)]
    return list(dict.fromkeys([*found, *safe]))[:limit]


async def is_production(db: Any, repo_id: str) -> bool:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    return bool(repo) and await targets_production(db, repo)


def run_status(scanner: Any) -> dict[str, Any]:
    """Ledger fields for a scanner that records ``last_status`` ("completed", "failed: why", …).

    ``run_details`` adds what else it knows: reason, warnings, auth_state.
    """
    status, _, reason = str(getattr(scanner, "last_status", "completed")).partition(": ")
    fields = {"status": status, "error": reason} if reason else {"status": status}
    return {**fields, **getattr(scanner, "run_details", {})}


def schemathesis_identities(
    auth_config: dict[str, Any] | None, secondary_auth_config: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """One Schemathesis identity per configured auth profile; anonymous when none."""
    identities = [
        {"name": name, "headers": _build_auth_headers(cfg)}
        for name, cfg in (("primary", auth_config), ("secondary", secondary_auth_config))
        if _build_auth_headers(cfg)
    ]
    return identities or [{"name": "anonymous", "headers": {}}]
