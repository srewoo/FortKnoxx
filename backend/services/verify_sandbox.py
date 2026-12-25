"""Sandboxed non-destructive PoC verification service for `POST /api/scans/{scan_id}/verify`.

Three outcomes: ``confirmed`` (seen again), ``validation_failed`` (looked, and it
is not there) and ``not_verifiable`` (nothing could be decided). Only a finding
whose check needs one plain request can be looked at again here.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from engines.api_testing.retest import RetestError, retest_record_from_finding
from engines.specialized.graphql_ws_scanner import GraphQLScanner
from services.dast_web_checks import _check_cors_reflection, _check_security_headers
from services.target_guard import TargetGuardError, validate_target_url

NOT_AUTOMATIC = (
    "This finding cannot be re-verified automatically: there is no stored request to replay. "
    "Run the live test again to check it."
)
USE_RETEST = (
    "Verify cannot check this finding. Use Retest, which replays its stored request as the test users."
)
# Answers that mean the check was turned away: what it did not see may still be there.
_TURNED_AWAY = frozenset({401, 403, 404, 405, 429})

# (seen again, what was seen); None: nothing could be decided.
Verdict = tuple[bool | None, str]
Check = Callable[[dict[str, Any], str, httpx.AsyncClient, bool], Awaitable[Verdict]]


async def _answer(client: httpx.AsyncClient, url: str) -> tuple[httpx.Response | None, str]:
    response = await client.get(url)
    if response.status_code >= 500:
        return None, f"The target answered HTTP {response.status_code}, so nothing could be decided."
    return response, ""


def _not_reproduced(response: httpx.Response) -> Verdict:
    status = response.status_code
    if status in _TURNED_AWAY or 300 <= status < 400:
        return None, f"The target answered HTTP {status}, so the check could not look."
    return False, "non-destructive probe did not reproduce"


async def _headers(finding: dict[str, Any], url: str, client: httpx.AsyncClient, _private: bool) -> Verdict:
    response, why = await _answer(client, url)
    if response is None:
        return None, why
    if response.status_code >= 300:  # a redirect's or an error page's headers are not the page's
        return None, f"The page now answers HTTP {response.status_code}, so its headers say nothing."
    now = _check_security_headers(url, {k.lower(): v for k, v in response.headers.items()})
    seen = finding.get("title") in [f["title"] for f in now]
    return seen, "The header problem is still there." if seen else "The header problem is no longer there."


async def _cors(finding: dict[str, Any], url: str, client: httpx.AsyncClient, _private: bool) -> Verdict:
    response, why = await _answer(client, url)
    if response is None:
        return None, why
    if await _check_cors_reflection(url, http_client=client):
        return True, "CORS origin reflection reproduced"
    return _not_reproduced(response)


async def _graphql(finding: dict[str, Any], url: str, client: httpx.AsyncClient, private: bool) -> Verdict:
    # A query, as the checks send: many endpoints refuse a plain GET and still answer this.
    response = await client.post(url, json={"query": "{__typename}"})
    if response.status_code >= 500:
        return None, f"The target answered HTTP {response.status_code}, so nothing could be decided."
    found = await GraphQLScanner(allow_private=private).scan(url, http_client=client)
    seen = any(r.get("category") == str(finding.get("category", "")).lower() for r in found)
    if seen:
        return True, "GraphQL finding reproduced"
    if _only_errors(response):
        return None, "The target answered the query with errors only, so the check could not look."
    return _not_reproduced(response)


def _only_errors(response: httpx.Response) -> bool:
    """GraphQL refuses with 200 and an ``errors`` list, for example for a missing login."""
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and bool(body.get("errors")) and not body.get("data")


async def _anonymous(finding: dict[str, Any], url: str, client: httpx.AsyncClient, _private: bool) -> Verdict:
    response, why = await _answer(client, url)
    if response is None:
        return None, why
    evidence = f"HTTP {response.status_code} unauthenticated response"
    if response.status_code == 200:
        return len(response.text.strip()) > 2, evidence
    return (False if response.status_code in (401, 403) else None), evidence


def _can_be_retested(finding: dict[str, Any]) -> bool:
    if finding.get("proof_outcome") != "confirmed" and not finding.get("retest"):
        return False
    try:
        retest_record_from_finding(finding)
    except RetestError:
        return False
    return True


def _check_for(category: str) -> Check | None:
    exact: dict[str, Check] = {
        "security-headers": _headers,
        "cors-misconfiguration": _headers,
        "cors-reflection": _cors,
        "graphql-introspection": _graphql,
        "graphql-batching": _graphql,
    }
    return exact.get(category) or (_anonymous if "unauthenticated" in category else None)


async def _verify(finding: dict[str, Any], client: httpx.AsyncClient, allow_private: bool) -> Verdict:
    check = _check_for(str(finding.get("category", "")).lower())
    addresses = (str(finding.get(key) or "") for key in ("file_path", "url"))
    target = next((a for a in addresses if urlsplit(a).scheme), "")
    if check is None or not target:
        return None, USE_RETEST if _can_be_retested(finding) else NOT_AUTOMATIC
    try:
        url = validate_target_url(target, allow_private=allow_private)
        return await check(finding, url, client, allow_private)
    except TargetGuardError as exc:
        return None, f"Blocked by target_guard: {exc}"
    except Exception as exc:  # noqa: BLE001
        return None, f"Verification probe error: {exc}"


_STATUS = {True: "confirmed", False: "validation_failed", None: "not_verifiable"}


def pending_recheck(mode: str) -> dict[str, str]:
    """What a finding is marked with while its re-check waits or runs."""
    return {
        "validation_status": "pending_validation",
        "verification_mode": mode,
        # So that start-up recovery only ends re-checks the previous server asked for.
        "verification_requested_at": datetime.now(UTC).isoformat(),
    }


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
            seen, evidence = await _verify(finding, client, allow_private)
            status = _STATUS[seen]
            await db.vulnerabilities.update_one(
                {"scan_id": scan_id, "id": fid},
                {"$set": {"validation_status": status, "verification_evidence": evidence,
                          "verified_at": datetime.now(UTC).isoformat()}},
            )  # fmt: skip
            results.append({"finding_id": fid, "validation_status": status, "evidence": evidence})
    finally:
        if owns:
            await client.aclose()
    return results
