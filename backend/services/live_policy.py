"""Which steps of a live scan do more than passive, read-only requests (ADR-021).

On a production target each such step needs an approval that names it. The
orchestrator is wrapped with ``production_read_only`` so that a caller which
forgets to ask still gets a read-only scan.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

from engines.api_testing.scan_support import is_production
from services.scan_pipeline import persist
from services.scan_state import ScanState
from services.webhooks import dispatch_webhook_event

logger = logging.getLogger(__name__)

DAST_WRITE = "dast_write"  # creates, changes or deletes data on the target
DAST_ACTIVE = "dast_active"  # sends attack traffic
PASSIVE_PROFILES = frozenset({"passive", "safe"})

# option -> (name shown to the user, approval actions it needs on production)
_STEPS: dict[str, tuple[str, frozenset[str]]] = {
    "enable_write_access": ("WriteAccessProbe", frozenset({DAST_WRITE})),
    "enable_nosql": ("NoSqlProbe", frozenset({DAST_ACTIVE})),
    "enable_jwt_tampering": ("JwtProbe", frozenset({DAST_ACTIVE})),
    # Fuzzes every method the description lists, DELETE included.
    "enable_schemathesis": ("Schemathesis", frozenset({DAST_WRITE, DAST_ACTIVE})),
    # The allowlisted templates include ones that send PUT and POST.
    "enable_nuclei": ("Nuclei", frozenset({DAST_ACTIVE})),
    # ADR-026: attack payloads, though none that changes data.
    "injection_classes": ("InjectionProofs", frozenset({DAST_ACTIVE})),
    # ADR-025: script payloads in parameters.
    "enable_client_xss": ("ClientXss", frozenset({DAST_ACTIVE})),
}
_ZAP = ("ZAP active scan", frozenset({DAST_ACTIVE}))
_RECON = ("Nuclei", frozenset({DAST_ACTIVE}))


def steps(options: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """The intrusive steps these scan options ask for, each with the approvals it needs."""
    found = {name: needs for flag, (name, needs) in _STEPS.items() if options.get(flag)}
    if options.get("enable_zap") and options.get("profile", "safe") not in PASSIVE_PROFILES:
        found[_ZAP[0]] = _ZAP[1]
    if options.get("scan_type") == "recon_nuclei":
        found[_RECON[0]] = _RECON[1]
    return found


def is_intrusive(options: Mapping[str, Any]) -> bool:
    """True when the scan needs proof that its target is the caller's to attack."""
    return bool(steps(options)) or bool(options.get("enable_access_suite"))


def _skipped(name: str, needs: frozenset[str]) -> dict[str, Any]:
    reason = f"Not run on a production target: no approval names {', '.join(sorted(needs))}."
    return {"name": name, "status": "skipped", "error": reason, "duration_ms": 0, "findings_count": 0}


def read_only(options: dict[str, Any], approved: set[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """``options`` without the steps no approval names, and a record of what was left out."""
    refused = {name: needs for name, needs in steps(options).items() if not needs <= approved}
    kept = {
        key: value for key, value in options.items() if key not in _STEPS or _STEPS[key][0] not in refused
    }
    if _ZAP[0] in refused:
        kept["profile"] = "safe"  # ZAP still watches; it does not attack
    skipped = [_skipped(name, needs) for name, needs in refused.items()]
    if options.get("enable_access_suite") and DAST_WRITE not in approved:
        skipped.append(_skipped("AccessSuite write tests", frozenset({DAST_WRITE})))
    return kept, skipped


Run = Callable[..., Awaitable[dict[str, Any]]]


def production_read_only(run: Run) -> Run:
    """Wrap ``run_dast_scan``: on production only the approved ``production_steps`` go beyond reading."""

    @functools.wraps(run)
    async def guarded(db: Any, *, production_steps: Sequence[str] = (), **options: Any) -> dict[str, Any]:
        approved = set(production_steps)
        if is_intrusive(options) and await is_production(db, options["repo_id"]):
            if options.get("scan_type") == "recon_nuclei" and DAST_ACTIVE not in approved:
                return await refuse(db, options["scan_id"], options["repo_id"], _skipped(*_RECON)["error"])
            options, skipped = read_only(options, approved)
            options["skipped_runs"] = skipped
        return await run(db, production_steps=sorted(approved), **options)

    return guarded


async def refuse(db: Any, scan_id: str, repo_id: str, reason: str) -> dict[str, Any]:
    """End a scan that may not run."""
    failed = ScanState.FAILED.value
    logger.warning("live scan %s refused: %s", scan_id, reason)
    await persist.mark_ended(db, None, scan_id, failed, reason)
    # Whoever waits for the scan to end must hear of this ending too.
    event = {"scan_id": scan_id, "repo_id": repo_id, "status": failed}
    await dispatch_webhook_event(db, "scan.completed", event)
    return {"scan_id": scan_id, "status": failed, "reason": reason}
