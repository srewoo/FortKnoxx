"""Keep access tests away from users who are not provably signed in."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from engines.api_testing.identities import IdentitySession
from engines.api_testing.login_state import SessionUnavailable, cleanup_allowed, track_use
from engines.api_testing.proof import ProofResult, ProofTest
from engines.api_testing.verify_login import VerifyContext, verify

logger = logging.getLogger(__name__)


async def verify_all(sessions: dict[str, IdentitySession], ctx: VerifyContext) -> None:
    for session in sessions.values():
        await verify(session, ctx)


def usable(sessions: dict[str, IdentitySession]) -> dict[str, IdentitySession]:
    """The anonymous client and the users whose login was verified; "not checked" is not enough."""
    return {n: s for n, s in sessions.items() if s.is_anonymous or s.login_record.state == "verified"}


def _skipped(test: ProofTest, reason: str) -> ProofResult:
    test.login_skip = reason  # type: ignore[attr-defined]
    return ProofResult(test, "skipped", reason, [])


async def _ended(used: set[IdentitySession]) -> list[IdentitySession]:
    return [s for s in used if not await s.still_logged_in()]


async def run_signed_in(test: ProofTest, run: Callable[[ProofTest], Awaitable[ProofResult]]) -> ProofResult:
    """A test that found nothing only counts if its users were still signed in afterwards."""
    original = test.cleanup
    if original:

        async def cleanup() -> None:
            with cleanup_allowed():
                await original()

        test.cleanup = cleanup
    for _ in range(2):  # once more if a session had silently ended and came back
        with track_use() as used:
            try:
                result = await run(test)
            except SessionUnavailable as exc:
                return _skipped(test, str(exc))
        if result.outcome == "confirmed":
            return result
        ended = await _ended(used)
        if not ended:
            return result
        gone = next((s for s in ended if s.login_record.blocked), None)
        if gone:
            return _skipped(test, gone.login_record.skip_reason(gone.display_name))
        unwatched = next((s for s in ended if s.probe is None), None)
        if unwatched:  # running it again could not be checked either, and may write twice
            return _skipped(test, f"could not tell whether {unwatched.display_name} was still signed in")
    return _skipped(test, f"the session of {ended[0].display_name} could not be confirmed after this test")


def report(sessions: dict[str, IdentitySession], tests: list[ProofTest]) -> dict[str, Any]:
    """The summary part: each user's login state, what was skipped for it, and how complete that leaves us."""
    users = [s for s in sessions.values() if not s.is_anonymous]
    identities = [{"name": s.display_name, "login_state": s.login_record.state or "unverified",
                   "reason": s.login_record.reason} for s in users]  # fmt: skip
    skipped = [{"test": f"{t.test_id} {t.target}", "reason": t.login_skip}  # type: ignore[attr-defined]
               for t in tests if getattr(t, "login_skip", None)]  # fmt: skip
    out: dict[str, Any] = {"identities": identities, "skipped_tests": skipped}
    warnings = [f"{i['name']}: {i['reason']}" for i in identities if i["login_state"] != "verified"]
    if warnings:
        good = any(i["login_state"] == "verified" for i in identities)
        out.update(status="partial" if good else "not_run", warnings=warnings,
                   reason="Some test users were not signed in, so the access tests that need them did not run.")  # fmt: skip
    elif skipped:
        out.update(status="partial", warnings=sorted({s["reason"] for s in skipped}),
                   reason="Some access tests could not be trusted and are listed as skipped.")  # fmt: skip
    return out
