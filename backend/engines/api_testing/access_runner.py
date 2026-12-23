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
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from engines.api_testing import canary as canary_mod
from engines.api_testing.checks import account_list, bfla, bl_read, bl_write
from engines.api_testing.checks.form_write import form_write_tests
from engines.api_testing.checks.mass_assignment import privilege_mass_assignment_proof
from engines.api_testing.checks.own_update import own_update_tests
from engines.api_testing.checks.shared_data import shared_data_tests
from engines.api_testing.checks.value_tampering import value_tampering_proof
from engines.api_testing.context import ContextEngine, natural_keys
from engines.api_testing.discovery_pass import explore
from engines.api_testing.http import add_observer
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.proof import ProofResult, ProofTest, run_proof

logger = logging.getLogger(__name__)
MAX_TESTS = 400
_PARAM_NAME = re.compile(r"\{[^}]+\}")


@dataclass
class AccessRunConfig:
    base_url: str
    routes: list[tuple[str, str]]
    primary_auth: dict[str, Any] | None
    secondary_auth: dict[str, Any] | None
    admin_auth: dict[str, Any] | None = None
    guards: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    is_production: bool = False
    seed_canaries: bool = True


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


_WRITE_METHODS = {"FK-BL005": "PUT", "FK-BL006": "DELETE"}


def _role(identity: str) -> str:
    """Matrix roles are about the relation to the object's owner, not the test user's name."""
    return identity if identity in ("anonymous", "admin") else "other_user"


def _observations(results: list[ProofResult]) -> list[dict[str, str]]:
    out = []
    for r in results:
        cell = r.test.cell
        if cell is None and r.test.test_id in _WRITE_METHODS:
            cell = (f"{_WRITE_METHODS[r.test.test_id]} {r.test.target}", "other_user")
        if cell is not None:
            out.append({"endpoint": cell[0], "role": cell[1], "outcome": r.outcome})
    return out


def _build_grid(
    cfg: AccessRunConfig,
    engine: ContextEngine,
    sessions: dict[str, IdentitySession],
    registry: canary_mod.CanaryRegistry | None,
) -> list[ProofTest]:
    """The fixed access grid, as ProofTests. Deterministic — not model discretion."""
    tests: list[ProofTest] = []
    users = _real_users(sessions)
    # Reads: every ID-bearing GET × each identity that is not the owner.
    for case in bl_read.read_cases(engine, cfg.routes, cfg.base_url):
        attackers = [u for u in users if u != case.owner] + ["anonymous"]
        for attacker in attackers:
            test = bl_read.build_read_test(case, attacker, sessions, engine, registry)
            test.cell = (f"GET {case.template}", _role(attacker))
            tests.append(test)
    # Writes: owner is primary, attacker is secondary (both must exist).
    if {"primary", "secondary"} <= set(sessions):
        owner_id = next(iter(engine.self_values.get("primary", {""})), None)
        tests += bl_write.write_tests(
            cfg.routes, cfg.base_url, sessions["primary"], sessions["secondary"], owner_id
        )
        tests += bl_write.profile_update_tests(
            engine, cfg.routes, cfg.base_url, sessions, "primary", "secondary"
        )
    # Create-side checks on a normal user: they make objects, so never on production.
    if not cfg.is_production and "primary" in sessions:
        base = cfg.base_url.rstrip("/") + "/"
        for coll in bl_write.writable_collections(cfg.routes):
            url = urljoin(base, coll.lstrip("/"))
            tests.append(privilege_mass_assignment_proof(url, creator=sessions["primary"], template=coll))
            tests.append(value_tampering_proof(url, creator=sessions["primary"], template=coll))
        tests += own_update_tests(engine, cfg.routes, cfg.base_url, sessions)
    tests += account_list.account_list_tests(engine, engine.bodies, cfg.base_url, sessions)
    tests += shared_data_tests(engine, cfg.base_url, sessions)
    return tests[:MAX_TESTS]


async def _bfla_tests(cfg: AccessRunConfig, sessions: dict[str, IdentitySession]) -> list[ProofTest]:
    candidates = bfla.candidate_routes(cfg.routes, cfg.guards)
    if not candidates:
        return []
    catch_all = await bfla.learn_catch_all(cfg.base_url, sessions["anonymous"])
    user = sessions.get("secondary") or sessions.get("primary")
    if user is None:
        return []
    tests = []
    for template in candidates:
        test = bfla.bfla_test(
            template, cfg.base_url, sessions.get("admin"), user, sessions["anonymous"], catch_all
        )
        test.cell = (f"GET {template}", "other_user")
        tests.append(test)
    return tests


async def _seed_canaries(
    cfg: AccessRunConfig, sessions: dict[str, IdentitySession], engine: ContextEngine, client: httpx.AsyncClient
) -> canary_mod.CanaryRegistry | None:
    """Give each test user a marked object to own (never on production): a known cross-user read target."""
    if not cfg.seed_canaries or cfg.is_production:
        return None
    registry = canary_mod.CanaryRegistry()
    add_observer(client, registry)
    base = cfg.base_url.rstrip("/")
    for name in _real_users(sessions):
        await sessions[name].ensure()
        for coll in bl_write.writable_collections(cfg.routes)[:5]:
            seeded = await canary_mod.seed(registry, sessions[name], base + "/" + coll.lstrip("/"))
            if seeded is not None:
                engine.add_self(name, sessions[name].identity.user_id)
                engine._claim(seeded.collection_url.replace(base, "") or coll, seeded.rid, name, "created_by", 0.9)
    return registry


_READS = ("FK-BL001", "FK-BL002", "FK-BL003")
_KEEP = (" It could NOT be put back", " The application refused to delete")  # notes a merged copy must not lose


def _merged(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per test, route and outcome: the same flaw seen on six objects is still one flaw."""
    kept: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        route = _PARAM_NAME.sub("{id}", str(finding.get("file_path")).rstrip("/"))
        key = (str(finding.get("test_id")), route, str(finding.get("proof_outcome")))
        first = kept.setdefault(key, finding)
        first["occurrences"] = first.get("occurrences", 0) + 1
        text = str(finding.get("description") or "")
        for note in (text[text.index(k):] for k in _KEEP if first is not finding and k in text):
            if note not in first["description"]:
                first["description"] += note
    for finding in kept.values():
        if finding["occurrences"] > 1:
            finding["description"] += (
                f" Seen in {finding['occurrences']} test cases on this route (other objects or test users)."
            )
    # "A read may be open to everyone by design" is answered when the anonymous read of that route is itself proven.
    proven_open = {route for (test_id, route, outcome) in kept if (test_id, outcome) == ("FK-BL011", "confirmed")}
    return [
        f
        for (test_id, route, outcome), f in kept.items()
        if not (outcome == "informational" and test_id in _READS and route in proven_open)
    ]


async def run_access_tests(cfg: AccessRunConfig, client: httpx.AsyncClient) -> dict[str, Any]:
    """Run the full access grid; returns findings plus a summary."""
    sessions = _sessions(cfg, client)
    engine = ContextEngine(item_keys=natural_keys(t for _, t in cfg.routes))

    registry = await _seed_canaries(cfg, sessions, engine, client)

    await explore(engine, sessions, cfg.base_url, cfg.routes)

    tests = _build_grid(cfg, engine, sessions, registry) + await _bfla_tests(cfg, sessions)
    if not cfg.is_production:  # these change data through HTML forms and put it back
        tests += await form_write_tests(engine, cfg.routes, cfg.base_url, sessions)
    results = [await _run_one(t) for t in tests]
    findings = _merged([f for r in results if (f := r.to_finding())])
    guessable = bfla.guessable_id_findings(engine)
    bola_collections = {
        f.get("file_path", "").rsplit("/{", 1)[0]
        for f in findings
        if f.get("proof_outcome") == "confirmed" and f.get("test_id", "").startswith("FK-BL")
    }
    for lead in guessable:
        if lead.get("collection") in bola_collections:
            lead.update(proof_outcome="confirmed", runtime_verified=True)
            lead.pop("triage_tier", None)
    findings += guessable

    cleanup_failed = 0
    survivors: list[str] = []
    if registry is not None:
        cleanup_failed = await canary_mod.cleanup(registry, sessions)
        survivors = await canary_mod.verify_clean(registry, sessions)
        findings += registry.findings()

    summary = _summary(tests, findings)
    summary.update(canary_cleanup_failed=cleanup_failed, canary_survivors=survivors)
    return {
        "findings": findings,
        "context_facts": [vars(f) for f in engine.facts()],
        "observations": _observations(results),
        "summary": summary,
    }


async def _run_one(test: ProofTest) -> ProofResult:
    """One broken test must not cost the scan every other result: it is logged and counted, not raised."""
    try:
        return await run_proof(test)
    except Exception as exc:  # noqa: BLE001
        logger.exception("access test %s on %s failed", test.test_id, test.target)
        test.errored = True  # type: ignore[attr-defined]
        return ProofResult(test, "skipped", f"the test itself failed: {type(exc).__name__}", [])


def _summary(tests: list[ProofTest], findings: list[dict[str, Any]]) -> dict[str, Any]:
    confirmed = sum(1 for f in findings if f.get("proof_outcome") == "confirmed")
    return {
        "tests_run": len(tests),
        "confirmed": confirmed,
        "needs_review": len(findings) - confirmed,
        "tests_errored": sorted({f"{t.test_id} {t.target}" for t in tests if getattr(t, "errored", False)}),
        "test_data_left_at": sorted(t.target for t in tests if getattr(t, "left_data", False)),
    }
