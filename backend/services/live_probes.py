"""The in-process probes of a live scan.

Each planner returns ``None`` when its check was not asked for, a sentence when
it was asked for and cannot run, or the coroutine function that runs it.
"""

from __future__ import annotations

import logging
from typing import Any

from engines.api_testing.ledger import tagged
from engines.api_testing.probe_confirm import confirm_probe_findings
from engines.api_testing.scan_support import is_production, protected_candidates
from engines.specialized.multi_role_probe import MultiRoleProber
from services import live_discovery, live_injection
from services.api_catalog import record_harvested
from services.live_context import LiveContext
from services.live_outcome import StageOutcome, access_outcome, write_probe_outcome
from services.live_run import LiveRun, Work

logger = logging.getLogger(__name__)

Plan = Work | str | None


def multi_role(ctx: LiveContext, run: LiveRun) -> Plan:
    paths = list(ctx.probe_paths or [])
    if not ((paths or ctx.harvested) and (ctx.auth_config or ctx.secondary_auth_config)):
        return None

    async def work() -> list[dict[str, Any]]:
        found = await tagged("authz_read", MultiRoleProber(allow_private=ctx.allow_private).probe(
            ctx.target_url, paths=paths, templates=ctx.harvested, primary_auth=ctx.acting_as("primary"),
            secondary_auth=ctx.acting_as("secondary"), http_client=ctx.http_client,
        ))  # fmt: skip
        # Task 2.2: candidates are re-decided by the proof protocol.
        return await tagged("authz_read", confirm_probe_findings(
            found, ctx.http_client, ctx.acting_as("primary"), ctx.acting_as("secondary")))  # fmt: skip

    return work


def nosql(ctx: LiveContext, run: LiveRun) -> Plan:
    if not ctx.enable_nosql:
        return None

    async def work() -> list[dict[str, Any]]:
        from engines.specialized.nosql_probe import NoSqlProbe

        return await tagged("injection_nosql", NoSqlProbe(allow_private=ctx.allow_private).probe(
            ctx.target_url, get_endpoints=ctx.form_urls + ctx.get_urls + list(ctx.probe_paths or []),
            login_paths=["/rest/user/login", "/login", "/api/login"],
            headers=ctx.fresh_headers, http_client=ctx.http_client,
        ))  # fmt: skip

    return work


def jwt(ctx: LiveContext, run: LiveRun) -> Plan:
    if not ctx.enable_jwt_tampering or ctx.unverified("primary"):
        return None  # an unverified login is listed as skipped by ScanLogins.mark
    if not ctx.auth_config:
        return "The token checks need a test user, and none was given."
    from engines.specialized.jwt_probe import _token_of

    if not _token_of(ctx.auth_config):
        return "The token checks need a test user that signs in with a JWT, and this one does not."

    async def work() -> StageOutcome:
        from engines.api_testing.checks.auth_bypass import relabel_jwt_findings
        from engines.specialized.jwt_probe import JwtProbe

        paths = await protected_candidates(ctx.db, ctx.repo_id, ctx.get_urls + list(ctx.probe_paths or []))
        if not paths:
            return StageOutcome(status="not_run", reason="The token checks found no known address to try.")
        found = await tagged("auth_bypass", JwtProbe(allow_private=ctx.allow_private).probe(
            ctx.target_url, protected_paths=paths, primary_auth=ctx.acting_as("primary"),
            http_client=ctx.http_client,
        ))  # fmt: skip
        relabel_jwt_findings(found)  # task 3.5: stable FK-AB ids
        return StageOutcome(found)

    return work


def write_access(ctx: LiveContext, run: LiveRun) -> Plan:
    if not ctx.enable_write_access or ctx.unverified("primary", "secondary"):
        return None  # as for the token checks
    if not (ctx.auth_config and ctx.secondary_auth_config):
        return "The write-access checks need two test users."
    from engines.specialized.write_access_probe import WriteAccessProbe, collections_from_templates

    collections = collections_from_templates(ctx.harvested)
    if not collections:
        return "The write-access checks found no list of objects in the application's pages to write to."

    async def work() -> StageOutcome:
        probe = WriteAccessProbe(allow_private=ctx.allow_private)
        found = await tagged("authz_write", probe.probe(
            ctx.target_url, collections=collections, primary_auth=ctx.acting_as("primary"),
            secondary_auth=ctx.acting_as("secondary"), http_client=ctx.http_client,
        ))  # fmt: skip
        found = await tagged("authz_write", confirm_probe_findings(
            found, ctx.http_client, ctx.acting_as("primary"), ctx.acting_as("secondary")))  # fmt: skip
        # Read after the findings were re-confirmed: those proofs create objects too.
        return write_probe_outcome(probe, found, ctx.http_client)

    return work


def access_suite(ctx: LiveContext, run: LiveRun) -> Plan:
    if not ctx.enable_access_suite:
        return None
    if not (ctx.auth_config and ctx.secondary_auth_config):
        run.access_suite = {"skipped": "needs two identities"}
        return "The access tests need two test users."

    async def work() -> StageOutcome:
        from engines.api_testing.scan_access import run_access_suite

        await _share_harvest(ctx)
        access = await run_access_suite(
            ctx.db, repo_id=ctx.repo_id, repo_path=ctx.repo_path, scan_id=ctx.scan_id, base_url=ctx.target_url,
            http_client=ctx.http_client, primary_auth=ctx.auth_config, secondary_auth=ctx.secondary_auth_config,
            admin_auth=ctx.admin_auth_config,
            is_production=await is_production(ctx.db, ctx.repo_id),
            production_writes="dast_write" in ctx.production_steps,
        )  # fmt: skip
        run.access_suite = access.get("summary") or {}
        return access_outcome(access)

    return work


async def _share_harvest(ctx: LiveContext) -> None:
    """On a first scan the addresses just read from the application are the only routes there are."""
    if not ctx.harvested:
        return
    try:
        await record_harvested(ctx.db, ctx.repo_id, ctx.harvested)
    except Exception as exc:  # noqa: BLE001 - the suite then reports that it knows no routes
        logger.warning("harvested routes not recorded for scan %s: %s", ctx.scan_id, exc)


PROBES: tuple[tuple[str, str, Any], ...] = (
    ("BrowserCrawl", "the browser crawl", live_discovery.plan),  # first: what it finds feeds the others
    ("ClientXss", "the script proof", live_discovery.plan_xss),
    ("MultiRoleProber", "multi-role probing", multi_role),
    ("NoSqlProbe", "injection probes", nosql),
    ("JwtProbe", "the JWT probe", jwt),
    ("WriteAccessProbe", "the write-access probe", write_access),
    ("AccessSuite", "the access-control suite", access_suite),
    ("InjectionProofs", "the injection proofs", live_injection.plan),
)
