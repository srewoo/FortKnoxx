"""Trying a browser-login test user on request (ADR-025).

This drives a real login against the registered application, so it is held to
what a scan's login is held to: an approval on production, and a limit so that
repeating it cannot lock the account.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

import httpx

from engines.api_testing.browser.contract import BrowserLoginFailed
from engines.api_testing.credential_store import mask
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.identity_store import COLLECTION
from engines.api_testing.login_state import LoginRecord
from engines.api_testing.verify_login import VerifyContext, verify
from engines.feature_tiers import experimental_enabled
from services.audit_writer import record_audit
from services.live_authorization import require_production_approval
from services.production_targets import targets_production

OFF = "Browser login is off: set FORTKNOXX_EXPERIMENTAL=browser_login."
_LIMIT, _WINDOW_S = 5, 600
recent: defaultdict[str, deque[float]] = defaultdict(deque)
_running: set[str] = set()


class TooMany(RuntimeError):
    """This test user was tried too often, or is being tried now."""


def enabled() -> bool:
    return experimental_enabled("browser_login")


def switched_on() -> dict[str, bool]:
    """Which browser features (ADR-025) this server offers, so that the page asks for nothing it would refuse."""
    crawl = experimental_enabled("browser_crawl")
    return {"login": enabled(), "crawl": crawl, "script_proof": crawl and experimental_enabled("client_xss")}


def _take_turn(identity_id: str) -> None:
    tries = recent[identity_id]
    while tries and time.monotonic() - tries[0] > _WINDOW_S:
        tries.popleft()
    if identity_id in _running or len(tries) >= _LIMIT:
        raise TooMany(f"A test user can be tried {_LIMIT} times in {_WINDOW_S // 60} minutes, one at a time.")
    tries.append(time.monotonic())


def _seen(exc: BrowserLoginFailed) -> dict[str, Any]:
    """What the runner reported about the page; no header or cookie value is part of it."""
    if exc.result is None:
        return {}
    return exc.result.model_dump(include={"step_index", "action", "final_url", "inputs", "page_message",
                                          "blocked_hosts"})  # fmt: skip


async def _attempt(identity: Identity, client: httpx.AsyncClient, context: VerifyContext) -> dict[str, Any]:
    session = IdentitySession(identity, client)
    try:
        material = await session.ensure()
    except BrowserLoginFailed as exc:
        return {"ok": False, "login_state": "failed", "reason": str(exc), "error": str(exc),
                "outcome": exc.outcome, **_seen(exc)}  # fmt: skip
    record: LoginRecord = await verify(session, context)
    ok = record.state == "verified"
    answer: dict[str, Any] = {"ok": ok, "login_state": record.state, "reason": record.reason,
              "outcome": "ok" if ok else "not_verified"}  # fmt: skip
    if not ok:
        answer["error"] = record.reason
    if record.state != "failed":
        answer |= {"headers": {k: mask(v) for k, v in material.headers.items()},
                   "cookies": sorted(material.cookies), "expires_at": material.expires_at}  # fmt: skip
    return answer


async def test_login(
    db: Any, repo: dict[str, Any], identity_id: str, identity: Identity, client: httpx.AsyncClient,
    context: VerifyContext, *, authorization_id: str | None,
) -> dict[str, Any]:  # fmt: skip
    """Raises ``LiveScanRefused`` (production, no approval) or ``TooMany``, before anything is sent."""
    if await targets_production(db, repo):
        await require_production_approval(db, repo, authorization_id=authorization_id, action="dast")
    _take_turn(identity_id)
    _running.add(identity_id)
    try:
        answer = await _attempt(identity, client, context)
    finally:
        _running.discard(identity_id)
    last = {
        "at": datetime.now(UTC).isoformat(),
        "outcome": answer["outcome"],
        "step_index": answer.get("step_index"),
    }
    await db[COLLECTION].update_one(
        {"id": identity_id, "repo_id": repo["id"]}, {"$set": {"last_login": last}}
    )
    await record_audit(action="identity.login_tested", target_type="identity", target_id=identity_id,
                       diff={"repo_id": repo["id"], "outcome": answer["outcome"]})  # fmt: skip
    return answer
