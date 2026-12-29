"""Run one live scan against a benchmark app and score it (inside run.sh's container).

Uses the production scan path (``run_dast_scan`` with the access suite and
every in-process probe on, plus routes extracted from the app's source), a
throwaway MongoDB, and the pre-registered ground truth.

``--agent`` runs the agent-driven scan (ADR-018) instead of the fixed one, so
the two can be scored side by side. It needs ANTHROPIC_API_KEY or
OPENAI_API_KEY in the environment and spends real money, capped by ``--max-cost``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from benchmarks.dast.identities import APPS, wait_ready
from benchmarks.dast.score import score
from motor.motor_asyncio import AsyncIOMotorClient

DATASETS = Path(__file__).resolve().parents[1] / "datasets"
# A throwaway app on the private Docker network: not production, and private addresses are intended (ADR-021).
_DECLARED = {"target_environment": "staging", "allow_private_dast": True}


async def scan(app: str, db: Any, *, zap: bool, active: bool = False, browser: bool = False, injection: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any], float]:
    from services.api_catalog import refresh_code_routes
    from engines.api_testing.injection_common import CLASSES
    from services.dast_orchestrator import run_dast_scan

    base, ready, setup = APPS[app]
    wait_ready(base + ready)
    auth = setup(base)
    repo_id, scan_id = f"bench-{app}", str(uuid.uuid4())
    source = str(DATASETS / app)
    await db.repositories.update_one(
        {"id": repo_id},
        {"$set": {"id": repo_id, "target_url": base, **_DECLARED}},
        upsert=True,
    )
    counts = await refresh_code_routes(db, repo_id, source)
    from services.request_shapes import refresh_code_shapes

    # Used only when FORTKNOXX_EXPERIMENTAL names request_builder (ADR-023); stored either way, as a code scan does.
    counts |= await refresh_code_shapes(db, repo_id, source)
    await db.scans.insert_one({"id": scan_id, "repo_id": repo_id, "status": "queued"})
    started = time.monotonic()
    result = await run_dast_scan(
        db, scan_id=scan_id, repo_id=repo_id, target_url=base, profile="active" if active or injection else "safe", allow_private=True,
        auth_config=auth["primary"], secondary_auth_config=auth["secondary"], admin_auth_config=auth["admin"],
        enable_access_suite=True, enable_write_access=True, enable_nosql=True, enable_jwt_tampering=True,
        enable_zap=zap, enable_browser_crawl=browser, enable_client_xss=browser, repo_path=source,
        injection_classes=list(CLASSES) if injection else None,
    )  # fmt: skip
    elapsed = time.monotonic() - started
    findings = await db.vulnerabilities.find({"scan_id": scan_id}, {"_id": 0}).to_list(10_000)
    ledger = result.get("coverage_ledger") or {}
    not_run = [r for r in ledger.get("scanners_failed_or_skipped", []) if r]  # a scanner that didn't run isn't "clean"
    used = {k: r[k] for r in ledger.get("scanners_executed", []) + not_run for k in ("crawl", "client_xss") if r.get(k)}
    if injection:
        used["injection_proofs"] = ((await db.scans.find_one({"id": scan_id})) or {}).get("injection_proofs")
    return findings, {**{k: result.get(k) for k in ("status", "error")}, **counts, **used, "not_run": not_run}, elapsed


async def agent_scan(app: str, db: Any, args: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, Any], float]:
    """The agent-driven scan on the same app, users and route inventory as ``scan``."""
    from engines.agent_pentest.scope import Scope
    from engines.agent_pentest.session import Limits
    from llm.orchestrator import LLMOrchestrator
    from llm.tool_loop import Budget, model_caller
    from services.api_catalog import refresh_code_routes
    from services.pentest_run import run_pentest_scan

    if not os.environ.get(f"{args.provider.upper()}_API_KEY"):
        raise SystemExit(f"--agent needs {args.provider.upper()}_API_KEY in the environment")
    base, ready, setup = APPS[app]
    wait_ready(base + ready)
    auth = setup(base)
    repo_id, scan_id = f"bench-{app}", str(uuid.uuid4())
    await db.repositories.update_one(
        {"id": repo_id}, {"$set": {"id": repo_id, "target_url": base, **_DECLARED}}, upsert=True
    )
    counts = await refresh_code_routes(db, repo_id, str(DATASETS / app))
    await db.scans.insert_one({"id": scan_id, "repo_id": repo_id, "status": "queued"})
    started = time.monotonic()
    result = await run_pentest_scan(
        db, scan_id=scan_id, repo_id=repo_id, target_url=base, auth=auth, allow_private=True,
        call_model=model_caller(LLMOrchestrator(), [(args.provider, args.model)]),
        scope=Scope(allow_writes=args.allow_writes),
        budget=Budget(max_turns=args.max_turns, max_cost_usd=args.max_cost),
        limits=Limits(max_proofs=args.max_tests),
    )  # fmt: skip
    elapsed = time.monotonic() - started
    findings = await db.vulnerabilities.find({"scan_id": scan_id}, {"_id": 0}).to_list(10_000)
    record = result.get("pentest") or {}
    meta = {
        "status": result.get("status"), "reason": result.get("reason"), **counts, "agent": True,
        "provider": args.provider, "model": (record.get("spend") or {}).get("agent", {}).get("models"),
        "coverage": {k: v for k, v in (record.get("coverage") or {}).items() if not isinstance(v, list)},
        "cost_usd": (record.get("spend") or {}).get("cost_usd"), "tests": len(record.get("tests") or []),
    }  # fmt: skip
    return findings, meta, elapsed


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("app", choices=sorted(APPS))
    ap.add_argument("--zap", action="store_true")
    ap.add_argument("--active", action="store_true", help="let ZAP send attack requests (its full scan)")
    ap.add_argument("--browser", action="store_true", help="add the browser crawl and the script proof (ADR-025)")
    ap.add_argument("--injection", action="store_true", help="add the injection proofs (ADR-026)")
    ap.add_argument("--agent", action="store_true", help="run the agent-driven scan instead of the fixed one")
    ap.add_argument("--provider", choices=("anthropic", "openai"), default="anthropic")
    ap.add_argument("--model", default=None)
    ap.add_argument("--allow-writes", action="store_true", help="agent: allow checks that change the test's own data")
    ap.add_argument("--max-cost", type=float, default=2.0, help="agent: spend cap in USD")
    ap.add_argument("--max-turns", type=int, default=40)
    ap.add_argument("--max-tests", type=int, default=40)
    args = ap.parse_args()
    db = AsyncIOMotorClient("mongodb://fkx-bench-mongo:27017")[f"bench_{uuid.uuid4().hex[:8]}"]
    if args.agent:
        findings, meta, elapsed = await agent_scan(args.app, db, args)
    else:
        findings, meta, elapsed = await scan(args.app, db, zap=args.zap, active=args.active, browser=args.browser, injection=args.injection)
    report = {**score(args.app, findings), "scan": {**meta, "seconds": round(elapsed, 1), "zap": args.zap, "active": args.active, "browser": args.browser, "injection": args.injection}}
    # One JSON document on stdout (run.sh saves it); logs go to stderr.
    print(json.dumps({"score": report, "findings": findings}, default=str))


if __name__ == "__main__":
    asyncio.run(main())
