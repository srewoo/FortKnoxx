"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request
from starlette.responses import Response

from .capture import RESERVED_PREFIXES, build_capture_router, cid_from_host, fixed_response, new_cid, record
from .config import Settings
from .dns_listener import DNSListener
from .logging_setup import get_logger
from .models import (
    InteractionOut,
    InteractionsResponse,
    PayloadResponse,
    Session,
    SessionRequest,
    SessionResponse,
)
from .ratelimit import TokenBucketLimiter
from .security import bearer_token, hash_secret, secret_matches, token_is_valid, unauthorized
from .storage import CapacityError, MemoryStorage, Storage


@dataclass
class AppState:
    settings: Settings
    storage: Storage
    clock: Callable[[], float]
    cid_limiter: TokenBucketLimiter
    ip_limiter: TokenBucketLimiter
    log: logging.Logger


def create_app(
    settings: Settings | None = None,
    clock: Callable[[], float] = time.time,
    storage: Storage | None = None,
) -> FastAPI:
    cfg = settings or Settings.from_env()
    state = AppState(
        settings=cfg,
        storage=storage
        or MemoryStorage(
            clock, cfg.max_sessions, cfg.max_payloads_per_session, cfg.max_interactions_per_session
        ),
        clock=clock,
        cid_limiter=TokenBucketLimiter(cfg.cid_rate_per_s, cfg.cid_burst, clock, cfg.max_rate_keys),
        ip_limiter=TokenBucketLimiter(cfg.ip_rate_per_s, cfg.ip_burst, clock, cfg.max_rate_keys),
        log=get_logger(),
    )

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        dns = DNSListener(cfg, state.storage, clock, state.log) if cfg.dns_enabled else None
        if dns:
            await dns.start()
        task = asyncio.create_task(_purge_loop(state))
        try:
            yield
        finally:
            if dns:
                await dns.close()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="FortKnoxx OOB server", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.oob = state
    _register_routes(app, state)
    app.include_router(build_capture_router(state))
    return app


async def _purge_loop(state: AppState) -> None:
    while True:
        await asyncio.sleep(state.settings.purge_interval_s)
        try:
            removed = await state.storage.purge_expired()
            if removed:
                state.log.info("purged_expired", extra={"removed": removed})
        except Exception:  # noqa: BLE001 - the timer must survive; failure is logged loudly
            state.log.exception("purge_failed")


def _register_routes(app: FastAPI, state: AppState) -> None:
    cfg = state.settings

    @app.middleware("http")
    async def host_capture(request: Request, call_next: Callable) -> Response:
        cid = cid_from_host(request.headers.get("host", ""), cfg.domain)
        if cid is not None and not request.url.path.startswith(RESERVED_PREFIXES):
            await record(state, request, cid, "host")
            return fixed_response()
        return await call_next(request)

    async def require_registration(request: Request) -> None:
        if not token_is_valid(bearer_token(request), cfg.registration_tokens):
            raise unauthorized()

    async def require_session(session_id: str, request: Request) -> Session:
        session = await state.storage.get_session(session_id)
        if not secret_matches(bearer_token(request), session.secret_hash if session else None):
            raise unauthorized()  # same answer for unknown session and wrong secret
        assert session is not None
        return session

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/sessions", response_model=SessionResponse, dependencies=[Depends(require_registration)])
    async def create_session(body: SessionRequest | None = None) -> SessionResponse:
        ttl = (body.ttl_seconds if body and body.ttl_seconds else None) or cfg.default_session_ttl_s
        ttl = min(ttl, cfg.max_session_ttl_s)
        secret = secrets.token_urlsafe(32)
        now = state.clock()
        session = Session(secrets.token_urlsafe(12), hash_secret(secret), now, now + ttl)
        try:
            await state.storage.create_session(session)
        except CapacityError as exc:
            raise HTTPException(status_code=503, detail="session capacity reached") from exc
        state.log.info("session_created", extra={"session_id": session.id, "ttl_s": ttl})
        return SessionResponse(
            session_id=session.id, secret=secret, expires_at=session.expires_at, warnings=cfg.warnings
        )

    @app.post("/v1/sessions/{session_id}/payloads", response_model=PayloadResponse)
    async def create_payload(session: Session = Depends(require_session)) -> PayloadResponse:
        cid = new_cid()
        try:
            await state.storage.add_cid(session.id, cid)
        except CapacityError as exc:
            raise HTTPException(status_code=429, detail="payload cap reached") from exc
        host = f"{cid}.{cfg.domain}" if cfg.domain else None
        return PayloadResponse(cid=cid, url=f"{cfg.public_base}/i/{cid}", hostname=host)

    @app.get("/v1/sessions/{session_id}/interactions", response_model=InteractionsResponse)
    async def list_interactions(cid: str | None = None, session: Session = Depends(require_session)) -> InteractionsResponse:
        items = await state.storage.list_interactions(session.id, cid)
        return InteractionsResponse(
            interactions=[InteractionOut(**_public(i)) for i in items],
            dropped=await state.storage.dropped(session.id, cid),
        )

    @app.delete("/v1/sessions/{session_id}", status_code=204)
    async def delete_session(session: Session = Depends(require_session)) -> Response:
        await state.storage.delete_session(session.id)
        state.log.info("session_deleted", extra={"session_id": session.id})
        return Response(status_code=204)


def _public(interaction: object) -> dict[str, object]:
    fields = InteractionOut.model_fields
    return {k: getattr(interaction, k) for k in fields}
