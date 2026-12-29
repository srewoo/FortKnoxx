"""Throttle guessed credentials, wherever a credential is checked.

WHY the rules below:
  * only a credential that was presented and rejected counts, once each: a
    signed-out page load or an open tab retrying a stale cookie is not guessing;
  * a check that fails (database down) counts too, or the environment tokens,
    which need no database, could be told apart from wrong guesses;
  * a blocked address gets the same refusal for right and wrong credentials, so
    nothing already in use can be confirmed by guessing;
  * a browser that signed in holds a signed proof for that one credential and
    keeps working, so a guesser behind a shared address cannot sign it out.
    Clients without cookies (CLI, CI, MCP) wait out the block with everyone else;
  * only as many are checked at once as there are failures left, so parallel
    guesses cannot all slip in.

The counters and the proof key live in this process: with several API processes
or replicas each one allows its own budget and knows only its own proofs. The
client is the connecting address; behind a reverse proxy, set uvicorn's
``FORWARDED_ALLOW_IPS`` to the proxy so it is not shared.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import secrets
import time
from collections import Counter, OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import HTTPException, Request, Response, status

LIMIT_ENV = "FORTKNOXX_AUTH_RATE_LIMIT"
_DEFAULT_LIMIT = 10
_WINDOW_SECONDS = 60
_DEVICE_COOKIE = "fk_device"
# A second proof: a browser holds one for the token it pasted and one for its session.
SESSION_DEVICE_COOKIE = "fk_device_session"
_DEVICE_MAX_AGE = 30 * 24 * 3600
_MAX_KEYS = 10_000


def configured_limit() -> int:
    raw = os.environ.get(LIMIT_ENV, "").strip() or str(_DEFAULT_LIMIT)
    if not raw.isdigit():
        raise ValueError(f"{LIMIT_ENV} must be a whole number (0 turns the limit off), got {raw!r}")
    return int(raw)


class Attempt:
    """One check of one credential; call ``reject`` when it is not accepted."""

    rejected = False

    def reject(self) -> None:
        self.rejected = True


class AuthThrottle:
    """Sliding one-minute window of rejected credentials per client, bounded in size."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._failed: OrderedDict[str, dict[str, float]] = OrderedDict()
        self._key = secrets.token_bytes(32)
        self._pending: dict[str, Counter[str]] = {}
        self._waiters: dict[str, list[asyncio.Future[None]]] = {}

    def __len__(self) -> int:
        return len(self._failed)

    def device_proof(self, credential: str) -> str:
        return hmac.new(self._key, _digest(credential).encode(), hashlib.sha256).hexdigest()

    @asynccontextmanager
    async def attempt(self, client: str, credential: str, proof: str = "") -> AsyncIterator[Attempt]:
        digest = _digest(credential)
        known = hmac.compare_digest(self.device_proof(credential).encode(), proof.encode("utf-8", "replace"))
        if not known:
            await self._admit(client, digest)
        attempt = Attempt()
        try:
            yield attempt
        except Exception:
            attempt.reject()
            raise
        finally:
            if attempt.rejected:
                self._record_failure(client, digest)
            if not known:
                self._finish(client, digest)

    async def _admit(self, client: str, digest: str) -> None:
        """Wait for a slot to check ``digest``, or refuse it unchecked."""
        while True:
            failed = self._recent_failures(client)
            if len(failed) >= self.limit:
                raise _too_many(int(_WINDOW_SECONDS - (time.monotonic() - min(failed.values()))) + 1)
            pending = self._pending.setdefault(client, Counter())
            if digest in pending or digest in failed or len(failed) + len(pending) < self.limit:
                pending[digest] += 1
                return
            waiter = asyncio.get_running_loop().create_future()
            self._waiters.setdefault(client, []).append(waiter)
            await waiter

    def _finish(self, client: str, digest: str) -> None:
        pending = self._pending[client]
        pending[digest] -= 1
        if not pending[digest]:
            del pending[digest]
        if not pending:
            del self._pending[client]
        for waiter in self._waiters.pop(client, []):
            if not waiter.done():
                waiter.set_result(None)

    def _recent_failures(self, client: str) -> dict[str, float]:
        failed = self._failed.get(client, {})
        now = time.monotonic()
        for digest in [d for d, at in failed.items() if now - at >= _WINDOW_SECONDS]:
            del failed[digest]
        return failed

    def _record_failure(self, client: str, digest: str) -> None:
        self._failed.setdefault(client, {}).setdefault(digest, time.monotonic())
        self._failed.move_to_end(client)
        while len(self._failed) > _MAX_KEYS:
            self._failed.popitem(last=False)


def _digest(credential: str) -> str:
    return hashlib.sha256(credential.encode("utf-8", "surrogatepass")).hexdigest()


def _too_many(wait: int) -> HTTPException:
    return HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        f"Too many failed sign-in attempts. Try again in {wait} seconds.",
        headers={"Retry-After": str(wait)},
    )


def _of(request: Request) -> AuthThrottle | None:
    app = request.scope.get("app")
    return getattr(getattr(app, "state", None), "auth_throttle", None)


def _proof_for(throttle: AuthThrottle, request: Request, credential: str) -> str:
    expected = throttle.device_proof(credential)
    sent = [request.cookies.get(n, "") for n in (_DEVICE_COOKIE, SESSION_DEVICE_COOKIE)]
    return expected if expected in sent else ""


@asynccontextmanager
async def throttled(request: Request, credential: str) -> AsyncIterator[Attempt]:
    """Guard one credential check with the throttle of the app serving it, if any."""
    throttle = _of(request)
    if throttle is None:
        yield Attempt()
        return
    client = request.client.host if request.client else "unknown"
    proof = _proof_for(throttle, request, credential)
    async with throttle.attempt(client, credential, proof) as attempt:
        yield attempt


def remember_device(
    request: Request, response: Response, credential: str, *, secure: bool, cookie: str = _DEVICE_COOKIE
) -> None:
    """Let this browser keep using an accepted credential while its address is blocked."""
    # Not a truth test: a throttle with no failures recorded has length zero.
    if (throttle := _of(request)) is not None:
        response.set_cookie(
            cookie,
            throttle.device_proof(credential),
            max_age=_DEVICE_MAX_AGE,
            httponly=True,
            secure=secure,
            samesite="strict",
            path="/api",
        )
