"""Run one live scan against a benchmark app and score it (inside run.sh's container).

Uses the production scan path (``run_dast_scan`` with the access suite and
every in-process probe on, plus routes extracted from the app's source), a
throwaway MongoDB, and the pre-registered ground truth.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any

from benchmarks.dast.identities import APPS, wait_ready
from benchmarks.dast.score import score
from motor.motor_asyncio import AsyncIOMotorClient

DATASETS = Path(__file__).resolve().parents[1] / "datasets"


async def scan(app: str, db: Any, *, zap: bool, active: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any], float]:
    from services.api_catalog import refresh_code_routes
    from services.dast_orchestrator import run_dast_scan

    base, ready, setup = APPS[app]
    wait_ready(base + ready)
    auth = setup(base)
    repo_id, scan_id = f"bench-{app}", str(uuid.uuid4())
    source = str(DATASETS / app)
    await db.repositories.update_one(
        {"id": repo_id},
        {"$set": {"id": repo_id, "target_url": base, "target_environment": "staging"}},
        upsert=True,
    )
    counts = await refresh_code_routes(db, repo_id, source)
    await db.scans.insert_one({"id": scan_id, "repo_id": repo_id, "status": "queued"})
    started = time.monotonic()
    result = await run_dast_scan(
        db, scan_id=scan_id, repo_id=repo_id, target_url=base, profile="active" if active else "safe", allow_private=True,
        auth_config=auth["primary"], secondary_auth_config=auth["secondary"], admin_auth_config=auth["admin"],
        enable_access_suite=True, enable_write_access=True, enable_nosql=True, enable_jwt_tampering=True,
        enable_zap=zap, repo_path=source,
    )  # fmt: skip
    elapsed = time.monotonic() - started
    findings = await db.vulnerabilities.find({"scan_id": scan_id}, {"_id": 0}).to_list(10_000)
    ledger = result.get("coverage_ledger") or {}
    not_run = [r for r in ledger.get("scanners_failed_or_skipped", []) if r]  # a scanner that didn't run isn't "clean"
    return findings, {**{k: result.get(k) for k in ("status", "error")}, **counts, "not_run": not_run}, elapsed


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("app", choices=sorted(APPS))
    ap.add_argument("--zap", action="store_true")
    ap.add_argument("--active", action="store_true", help="let ZAP send attack requests (its full scan)")
    args = ap.parse_args()
    db = AsyncIOMotorClient("mongodb://fkx-bench-mongo:27017")[f"bench_{uuid.uuid4().hex[:8]}"]
    findings, meta, elapsed = await scan(args.app, db, zap=args.zap, active=args.active)
    report = {**score(args.app, findings), "scan": {**meta, "seconds": round(elapsed, 1), "zap": args.zap, "active": args.active}}
    # One JSON document on stdout (run.sh saves it); logs go to stderr.
    print(json.dumps({"score": report, "findings": findings}, default=str))


if __name__ == "__main__":
    asyncio.run(main())
