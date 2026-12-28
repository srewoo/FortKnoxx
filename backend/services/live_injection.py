"""The injection proofs as a stage of a live scan (ADR-026): when they may run, and how the stage ended.

They run only when all of these hold: the scan asked for them, the experimental
feature is switched on, the scan's profile is ``active``, and, on a production
target, an approval names ``dast_active``. Anything else is recorded as not run,
with the reason. Requests with a body are never sent to a production target.
"""

from __future__ import annotations

import logging
from typing import Any

from engines.api_testing.injection_candidates import candidates_for
from engines.api_testing.injection_runner import InjectionConfig, run_injection_tests
from engines.api_testing.request_seeds import request_seeds
from engines.api_testing.scan_support import is_production
from engines.feature_tiers import experimental_enabled
from services.live_context import LiveContext
from services.live_outcome import NOT_RUN, PARTIAL, StageOutcome
from services.live_policy import DAST_ACTIVE
from services.live_run import LiveRun, Work

logger = logging.getLogger(__name__)

FEATURE = "injection_proofs"
OFF = "The injection proofs are an experimental feature that is switched off on this server."
NOT_ACTIVE = (
    "The injection proofs send attack requests, so they run only in a scan with the profile 'active'."
)
NOT_APPROVED = "Not run on a production target: no approval names dast_active."
NO_INPUT = (
    "nothing was tested: the injection proofs found no input to try. Scan the repository, import an API "
    "description, or list addresses with their parameters in probe_paths."
)


def _not_run(run: LiveRun, reason: str) -> str:
    run.injection = {"status": NOT_RUN, "reason": reason}
    return reason


def plan(ctx: LiveContext, run: LiveRun) -> Work | str | None:
    if not ctx.injection_classes:
        return None
    if not experimental_enabled(FEATURE):
        return _not_run(run, OFF)
    if ctx.profile != "active":
        return _not_run(run, NOT_ACTIVE)

    async def work() -> StageOutcome:
        production = await is_production(ctx.db, ctx.repo_id)
        if production and DAST_ACTIVE not in ctx.production_steps:
            return StageOutcome(status=NOT_RUN, reason=_not_run(run, NOT_APPROVED))
        cands = candidates_for(
            ctx.target_url,
            urls=[*ctx.form_urls, *(p for p in ctx.probe_paths or [] if "?" in p)],
            seeds=request_seeds(ctx.target_url, ctx.repo_path, writes=not production),
            shapes=await _shapes(ctx),
            templates=ctx.harvested,
            bodies=not production,
        )
        if not cands:
            return StageOutcome(status=NOT_RUN, reason=_not_run(run, NO_INPUT))
        cfg = InjectionConfig(ctx.target_url, list(ctx.injection_classes), ctx.acting_as("primary"))
        result = await run_injection_tests(cfg, ctx.http_client, cands, ctx.callbacks)
        outcome = stage_outcome(result)
        run.injection = {**result["summary"], "status": outcome.status, "reason": outcome.reason,
                         "bodies_sent": not production}  # fmt: skip
        return outcome

    return work


async def _shapes(ctx: LiveContext) -> list[Any]:
    try:
        from services.request_shapes import load_shapes

        return await load_shapes(ctx.db, ctx.repo_id)
    except Exception as exc:  # noqa: BLE001 - one source of inputs less; the others are still used
        logger.warning("stored request shapes not read for scan %s: %s", ctx.scan_id, type(exc).__name__)
        return []


def stage_outcome(result: dict[str, Any]) -> StageOutcome:
    """The stage is partial when it was cut short, and says which classes did not run and why."""
    summary = result["summary"]
    classes: dict[str, dict[str, Any]] = summary["classes"]
    outcome = StageOutcome(list(result["findings"]))
    idle = {name: c["reason"] for name, c in classes.items() if c["status"] == NOT_RUN}
    if summary["allowance_used_up"]:
        outcome.worsen(PARTIAL, f"The injection proofs stopped early: {summary['request_allowance']} requests "
                                "were allowed and all were used.")  # fmt: skip
    elif classes and len(idle) == len(classes):
        outcome.worsen(NOT_RUN, "nothing was tested: " + "; ".join(f"{n}: {why}" for n, why in idle.items()))
    for name, why in idle.items():
        outcome.warnings.append(f"Injection proofs for {name} did not run: {why}.")
    if undecided := summary["undecided"]:
        outcome.warnings.append(f"{len(undecided)} injection proof(s) could not decide either way.")
    return outcome
