"""The stages of a live scan that run a separate tool. Planners as in ``live_probes``."""

from __future__ import annotations

from typing import Any

from engines.api_testing.request_seeds import request_seeds
from engines.api_testing.scan_support import is_production, schemathesis_identities
from services.dast_discovery import _seed_urls
from services.live_context import LiveContext
from services.live_outcome import StageOutcome, fuzzer_outcome, scanner_status
from services.live_probes import Plan
from services.live_run import LiveRun
from services.zap_description import READ_ONLY, description_for_zap


def zap(ctx: LiveContext, run: LiveRun) -> Plan:
    if not ctx.zap_enabled:
        return None

    async def work() -> StageOutcome:
        from scanners.zap_dast_scanner import ZAPDastScanner, for_profile, stoppable

        scanner, mode = for_profile(stoppable(run.control, ctx.zap_scanner or ZAPDastScanner()), ctx.profile)
        is_prod = await is_production(ctx.db, ctx.repo_id)
        spec, may_write = await description_for_zap(
            ctx.db,
            ctx.repo_id,
            ctx.target_url,
            ctx.production_steps,
            served=ctx.spec_target,
            repo_path=ctx.repo_path,
            full=mode == "full",
        )
        findings = await scanner.scan_target(
            ctx.target_url,
            scan_type=mode,
            api_spec_path=spec,
            auth_config=ctx.auth_config,
            seed_urls=_seed_urls(ctx.target_url, ctx.harvested),
            seed_requests=request_seeds(ctx.target_url, ctx.repo_path, writes=mode == "full" and not is_prod),
            enable_dom_xss=ctx.enable_dom_xss,
            enable_beta_rules=ctx.enable_dom_xss or ctx.enable_nosql,
            may_write=may_write,
        )
        return zap_outcome(findings, scanner, may_write)

    return work


def zap_outcome(findings: list[dict[str, Any]], scanner: Any, may_write: bool) -> StageOutcome:
    """How the ZAP run ended, with what the scanner noted about it (reason, warnings, auth_state)."""
    details = dict(getattr(scanner, "run_details", {}))
    warnings = [str(w) for w in details.pop("warnings", [])] + ([] if may_write else [READ_ONLY])
    outcome = StageOutcome(findings, warnings=warnings, extra=details)
    return scanner_status(outcome, str(getattr(scanner, "last_status", "completed")))


def dom_xss(ctx: LiveContext, run: LiveRun) -> Plan:
    if ctx.enable_dom_xss and not ctx.zap_enabled:
        return "The DOM cross-site scripting check is part of ZAP, which was not turned on."
    return None


def schemathesis(ctx: LiveContext, run: LiveRun) -> Plan:
    if not (ctx.enable_schemathesis or ctx.schemathesis_scanner is not None):
        return None
    spec = ctx.spec_target
    if not spec:
        return "API fuzzing needs an OpenAPI description, and none was found or registered."

    async def work() -> StageOutcome:
        from scanners.schemathesis_scanner import SchemathesisScanner

        scanner = ctx.schemathesis_scanner or SchemathesisScanner()
        return fuzzer_outcome(await scanner.scan_identities(
            repo_path=".",
            identities=schemathesis_identities(ctx.auth_config, ctx.secondary_auth_config),
            base_url=ctx.target_url,
            spec_path=spec,
        ))  # fmt: skip

    return work


def nuclei(ctx: LiveContext, run: LiveRun) -> Plan:
    templates = ctx.nuclei_templates
    if templates is None:
        return None

    async def work() -> list[dict[str, Any]]:
        from scanners import nuclei_scanner

        return await nuclei_scanner.scan_url(ctx.target_url, templates)

    return work


EXTERNAL: tuple[tuple[str, str, Any], ...] = (
    ("ZAP", "ZAP", zap),
    ("DomXss", "ZAP", dom_xss),
    ("Schemathesis", "Schemathesis", schemathesis),
    ("Nuclei", "Nuclei", nuclei),
)
