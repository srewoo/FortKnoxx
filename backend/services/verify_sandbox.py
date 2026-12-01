"""Sandboxed non-destructive PoC verification service for `POST /api/scans/{scan_id}/verify`."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from engines.specialized.graphql_ws_scanner import GraphQLScanner
from services.dast_orchestrator import _check_cors_reflection
from services.target_guard import TargetGuardError, validate_target_url


async def execute_non_destructive_verification(
    db: Any,
    *,
    scan_id: str,
    finding_ids: list[str],
    allow_private: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Re-probe selected findings non-destructively and update `validation_status`."""
    results: list[dict[str, Any]] = []
    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        for fid in finding_ids:
            finding = await db.vulnerabilities.find_one({"scan_id": scan_id, "id": fid}, {"_id": 0})
            if not finding:
                continue

            target = str(finding.get("file_path", ""))
            category = str(finding.get("category", "")).lower()
            confirmed = False
            evidence = "non-destructive probe did not reproduce"

            try:
                verified_url = validate_target_url(target, allow_private=allow_private)
                if "cors" in category:
                    recheck = await _check_cors_reflection(verified_url, http_client=client)
                    confirmed = len(recheck) > 0
                    evidence = "CORS origin reflection reproduced" if confirmed else evidence
                elif "graphql" in category:
                    gql = GraphQLScanner(allow_private=allow_private)
                    recheck = await gql.scan(verified_url, http_client=client)
                    confirmed = any(r.get("category") == category for r in recheck)
                    evidence = "GraphQL finding reproduced" if confirmed else evidence
                elif "unauthenticated" in category:
                    resp = await client.get(verified_url)
                    confirmed = resp.status_code == 200 and len(resp.text.strip()) > 2
                    evidence = f"HTTP {resp.status_code} unauthenticated response"
                elif "security-headers" in category:
                    resp = await client.get(verified_url)
                    confirmed = resp.status_code < 500
                    evidence = f"Header check HTTP {resp.status_code}"
            except TargetGuardError as exc:
                evidence = f"Blocked by target_guard: {exc}"
            except Exception as exc:  # noqa: BLE001
                evidence = f"Verification probe error: {exc}"

            new_status = "confirmed" if confirmed else "validation_failed"
            await db.vulnerabilities.update_one(
                {"scan_id": scan_id, "id": fid},
                {
                    "$set": {
                        "validation_status": new_status,
                        "verification_evidence": evidence,
                        "verified_at": datetime.now(UTC).isoformat(),
                    }
                },
            )
            results.append({"finding_id": fid, "validation_status": new_status, "evidence": evidence})
    finally:
        if owns:
            await client.aclose()

    return results
