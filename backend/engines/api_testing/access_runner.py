"""Phase 3 access-control runner (task 3.2, ties 3.1/3.3/3.4 together).

Orchestration only — the oracles and attack steps live in the ``checks``
and ``proofs_*`` modules. The runner:

1. runs a read-only discovery pass so the context engine learns ownership;
2. seeds a canary per identity (skipped on ``production``);
3. builds the fixed grid — every ID-bearing route × {owner, each other
   user, anonymous, admin} — from the context facts and known routes;
4. runs each ``ProofTest`` through ``run_proof``;
5. deletes every seeded/created object and verifies none survive;
6. collects canary hits, guessable-id findings and the intended-policy join.

Only ``confirmed`` results become main-list findings; the rest carry
``triage_tier=needs_review``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from engines.api_testing import access_canaries, access_report, login_gate
from engines.api_testing import canary as canary_mod
from engines.api_testing.checks import account_list, bfla, bl_read, bl_write
from engines.api_testing.checks.form_write import form_write_tests
from engines.api_testing.checks.mass_assignment import privilege_mass_assignment_proof
from engines.api_testing.checks.own_update import own_update_tests
from engines.api_testing.checks.shared_data import shared_data_tests
from engines.api_testing.checks.value_tampering import value_tampering_proof
from engines.api_testing.context import ContextEngine, natural_keys
from engines.api_testing.created import CreatedObjects, created_by
from engines.api_testing.discovery_pass import explore
from engines.api_testing.egress import cleanup_window
from engines.api_testing.http import policy_of
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.proof import ProofResult, ProofTest, run_proof
from engines.api_testing.verify_login import VerifyContext

logger = logging.getLogger(__name__)
MAX_TESTS = 400


@dataclass
class AccessRunConfig:
    base_url: str
    routes: list[tuple[str, str]]
    primary_auth: dict[str, Any] | None
    secondary_auth: dict[str, Any] | None
    admin_auth: dict[str, Any] | None = None
    guards: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    is_production: bool = False
    # An approval names the write step: the only thing that allows changing a production target.
    production_writes: bool = False
    seed_canaries: bool = True
    expected: Any = None  # expected.apply.Declared: the declaration and route leads (ADR-024)


def _sessions(cfg: AccessRunConfig, client: httpx.AsyncClient) -> dict[str, IdentitySession]:
    out = {
        "primary": IdentitySession(identity_from_auth_config("primary", cfg.primary_auth), client),
        "secondary": IdentitySession(identity_from_auth_config("secondary", cfg.secondary_auth), client),
        "anonymous": IdentitySession(Identity("anonymous", role="anonymous"), client),
    }
    if cfg.admin_auth:
        out["admin"] = IdentitySession(
            identity_from_auth_config("admin", cfg.admin_auth, role="admin"), client
        )
    return out


def _real_users(sessions: dict[str, IdentitySession]) -> list[str]:
    return [n for n, s in sessions.items() if not s.is_anonymous]


def _role(identity: str) -> str:
    """Matrix roles are about the relation to the object's owner, not the test user's name."""
    return identity if identity in ("anonymous", "admin") else "other_user"


def _declared_admin(sessions: dict[str, IdentitySession], name: str) -> bool:
    return sessions[name].identity.role == "admin"


def _cap_privileged(tests: list[ProofTest], engine: ContextEngine, attacker: str) -> list[ProofTest]:
    """An attacker the scan knows to be privileged can never prove an ownership flaw."""
    if how := engine.privileged.get(attacker):
        for test in tests:
            test.max_outcome = "likely"
            test.cap_reason = f"'{attacker}' is an administrator ({how}), so this may be intended."
    return tests


def _write_grid(
    cfg: AccessRunConfig,
    engine: ContextEngine,
    sessions: dict[str, IdentitySession],
    unknown: list[dict[str, str]],
) -> list[ProofTest]:
    """Writes: the owner is primary, the attacker is secondary."""
    owner_id = engine.user_id("primary")
    if owner_id is None:
        why = "the primary test user's own id is not known, so no record could be created in their name"
        unknown += [
            {"test_id": "FK-MA001", "target": coll, "reason": why}
            for coll in bl_write.writable_collections(cfg.routes)
        ]
    tests = bl_write.write_tests(
        cfg.routes, cfg.base_url, sessions["primary"], sessions["secondary"], owner_id
    )
    tests += bl_write.profile_update_tests(engine, cfg.routes, cfg.base_url, sessions, "primary", "secondary")
    return _cap_privileged(tests, engine, "secondary")


def _build_grid(
    cfg: AccessRunConfig,
    engine: ContextEngine,
    sessions: dict[str, IdentitySession],
    registry: canary_mod.CanaryRegistry | None,
    unknown: list[dict[str, str]],
    unbuilt: list[dict[str, str]],
) -> list[ProofTest]:
    """The fixed access grid, as ProofTests. Deterministic — not model discretion."""
    tests: list[ProofTest] = []
    users = _real_users(sessions)
    # Reads: every ID-bearing GET × each identity that is not the owner.
    for case in bl_read.read_cases(engine, cfg.routes, cfg.base_url, unknown, unbuilt):
        # A declared administrator's read is their job, not a test.
        attackers = [u for u in users if u != case.owner and not _declared_admin(sessions, u)] + ["anonymous"]
        for attacker in attackers:
            test = bl_read.build_read_test(case, attacker, sessions, engine, registry)
            test.cell = (f"GET {case.template}", _role(attacker))
            tests.append(test)
    # Writes: owner is primary, attacker is secondary (both must exist).
    may_write = cfg.production_writes or not cfg.is_production
    if may_write and {"primary", "secondary"} <= set(sessions):
        tests += _write_grid(cfg, engine, sessions, unknown)
    # Create-side checks on a normal user: they make objects, so never on production.
    if not cfg.is_production and "primary" in sessions:
        base = cfg.base_url.rstrip("/") + "/"
        for coll in bl_write.writable_collections(cfg.routes):
            url = urljoin(base, coll.lstrip("/"))
            tests.append(privilege_mass_assignment_proof(url, creator=sessions["primary"], template=coll))
            tests.append(value_tampering_proof(url, creator=sessions["primary"], template=coll))
        tests += own_update_tests(engine, cfg.routes, cfg.base_url, sessions)
    lists = account_list.account_list_tests(engine, engine.bodies, cfg.base_url, sessions)
    lists += shared_data_tests(engine, cfg.base_url, sessions)
    tests += _cap_privileged(lists, engine, "primary")
    return tests


async def _bfla_tests(cfg: AccessRunConfig, sessions: dict[str, IdentitySession]) -> list[ProofTest]:
    candidates = bfla.candidate_routes(cfg.routes, cfg.guards)
    if not candidates:
        return []
    catch_all = await bfla.learn_catch_all(cfg.base_url, sessions["anonymous"])
    signed_in = login_gate.usable(sessions)
    # With nobody verified, the test is still built so it is listed as skipped.
    user = signed_in.get("secondary") or signed_in.get("primary") or sessions.get("secondary")
    if user is None:
        return []
    tests = []
    for template in candidates:
        test = bfla.bfla_test(
            template, cfg.base_url, signed_in.get("admin"), user, sessions["anonymous"], catch_all
        )
        test.cell = (f"GET {template}", "other_user")
        tests.append(test)
    return tests


async def _discover(
    cfg: AccessRunConfig,
    engine: ContextEngine,
    sessions: dict[str, IdentitySession],
    client: httpx.AsyncClient,
) -> canary_mod.CanaryRegistry | None:
    signed_in = login_gate.usable(sessions)
    registry = await access_canaries.seed_canaries(cfg, signed_in, engine, client)
    await explore(engine, signed_in, cfg.base_url, cfg.routes)
    if registry is not None:  # what a shared listing showed is not private, whatever the other listings say
        engine.offered |= {
            (access_canaries.collection_in(cfg, s), s.rid)
            for v, s in registry.seeded.items()
            if v in registry.offered
        }
        engine.finalize()
    return registry


@dataclass
class _Run:
    """What one run of the grid has gathered so far; kept when a stop or an error ends it early."""

    engine: ContextEngine
    registry: canary_mod.CanaryRegistry | None = None
    tests: list[ProofTest] = field(default_factory=list)
    results: list[ProofResult] = field(default_factory=list)
    unknown: list[dict[str, str]] = field(default_factory=list)
    unbuilt: list[dict[str, str]] = field(default_factory=list)  # routes no test case could be built for
    cleanup_failed: int = 0
    survivors: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)  # test data whose removal could not be looked up


async def _test(
    run: _Run, cfg: AccessRunConfig, sessions: dict[str, IdentitySession], client: httpx.AsyncClient
) -> None:
    run.registry = await _discover(cfg, run.engine, sessions, client)
    grid = _build_grid(cfg, run.engine, sessions, run.registry, run.unknown, run.unbuilt)
    run.tests = run.engine.capped("access tests", grid, MAX_TESTS) + await _bfla_tests(cfg, sessions)
    run.tests += cfg.expected.add_back(grid[MAX_TESTS:]) if cfg.expected else []
    if not cfg.is_production:  # these change data through HTML forms and put it back
        try:
            forms = await form_write_tests(run.engine, cfg.routes, cfg.base_url, login_gate.usable(sessions))
            run.tests += _cap_privileged(forms, run.engine, "secondary")
        except SessionUnavailable as exc:
            logger.warning("form write tests not built: %s", exc)
    policy = policy_of(client)
    for test in run.tests:
        if policy is not None and policy.stopped:
            run.results.append(ProofResult(test, "skipped", "not run: the scan was stopped", []))
        else:
            run.results.append(await _run_one(test))


async def _clean_up(run: _Run, sessions: dict[str, IdentitySession], ledger: CreatedObjects) -> None:
    """Delete everything the run created. Called however the run ended."""
    with cleanup_window():
        if run.registry is not None:
            run.cleanup_failed = await canary_mod.cleanup(run.registry, sessions)
            run.survivors = await canary_mod.verify_clean(run.registry, sessions, run.unchecked)
        await ledger.sweep()


async def run_access_tests(cfg: AccessRunConfig, client: httpx.AsyncClient) -> dict[str, Any]:
    """Run the full access grid; returns findings plus a summary."""
    sessions = _sessions(cfg, client)
    run = _Run(ContextEngine(item_keys=natural_keys(t for _, t in cfg.routes)))
    ledger = created_by(client)
    ledger.item_keys.update(run.engine.item_keys)
    try:
        # A login counts only on evidence; tests of a user who is not verified are skipped and listed.
        await login_gate.verify_all(sessions, VerifyContext(cfg.base_url, cfg.routes, cfg.is_production))
        await _test(run, cfg, sessions, client)
    finally:
        await _clean_up(run, sessions, ledger)
    return _report(run, cfg, ledger, client, sessions)


def _report(
    run: _Run,
    cfg: AccessRunConfig,
    ledger: CreatedObjects,
    client: httpx.AsyncClient,
    sessions: dict[str, IdentitySession],
) -> dict[str, Any]:
    engine, registry = run.engine, run.registry
    judged = cfg.expected.judge(run.results, sessions) if cfg.expected else None
    kept = judged.results if judged else run.results  # an access the declaration allows is no finding
    findings = access_report.merged([f for r in kept if (f := r.to_finding())])
    findings += access_report.guessable(bfla.guessable_id_findings(engine), findings)
    if registry is not None:
        findings += registry.findings(
            lambda seeded, reader: access_canaries.doubt(cfg, engine, seeded, reader)
        )
    policy = policy_of(client)
    summary = access_report.summary(
        run.tests, findings, run.results, run.unknown, left=ledger.left(), left_out=engine.left_out,
        unanswered=engine.unanswered, refused=len(engine.refused), stopped=bool(policy and policy.stopped),
        unbuilt=run.unbuilt, sampled=engine.sampled,
    )  # fmt: skip
    summary.update(canary_cleanup_failed=run.cleanup_failed, canary_survivors=run.survivors)
    summary["tests_skipped"] = sum(r.outcome == "skipped" for r in run.results)  # no working baseline
    summary.update(login_gate.report(sessions, run.tests))
    access_report.note_unchecked(summary, run.unchecked)
    return {
        "findings": findings,
        "context_facts": [vars(f) for f in engine.facts()],
        "observations": access_report.observations(run.results),
        "summary": summary,
        "expected": judged,
    }


async def _run_one(test: ProofTest) -> ProofResult:
    """One broken test must not cost the scan every other result: it is logged and counted, not raised."""
    try:
        return await login_gate.run_signed_in(test, run_proof)
    except Exception as exc:  # noqa: BLE001
        logger.exception("access test %s on %s failed", test.test_id, test.target)
        test.errored = True
        return ProofResult(test, "inconclusive", f"the test itself failed: {type(exc).__name__}", [])
