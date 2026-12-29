"""Application startup and shutdown: Mongo, shared services, health, sweepers."""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from motor.motor_asyncio import AsyncIOMotorClient

from api import deps
from db_client.mongo_guard import DatabaseSetupError, check_database_access, require_credentials

logger = logging.getLogger(__name__)


def get_required_env(key: str, description: str) -> str:
    value = os.environ.get(key)
    if not value:
        raise OSError(
            f"Required environment variable '{key}' ({description}) is not set. "
            "Check your .env file or environment configuration."
        )
    return value


def create_mongo() -> tuple[Any, Any]:
    """Build the Motor client from MONGO_URL / DB_NAME; exits on bad config."""
    try:
        url = get_required_env("MONGO_URL", "MongoDB connection string")
        name = get_required_env("DB_NAME", "MongoDB database name")
        require_credentials(url)
        client = AsyncIOMotorClient(url, serverSelectionTimeoutMS=5000)
    except Exception as exc:  # noqa: BLE001 - startup cannot continue without Mongo
        logger.critical("MongoDB configuration error: %s", exc)
        raise SystemExit(1) from exc
    return client, client[name]


async def require_database(db: Any) -> None:
    """Exit with the reason when the database cannot be used."""
    try:
        await check_database_access(db)
    except DatabaseSetupError as exc:
        logger.critical("MongoDB connection failed: %s", exc)
        raise SystemExit(1) from exc


async def bind_services(client: Any, db: Any) -> None:
    from db_client.tenant_scope import TenantDatabase
    from engines.api_testing.indexes import ensure_api_testing_indexes
    from llm.tenant_orchestrator import TenantOrchestrator
    from secrets_vault.encryption import encryption_service
    from services.stored_secrets import encrypt_plaintext_secrets
    from services.tenancy import migrate
    from settings.git_integration import git_integration_service
    from settings.manager import settings_manager

    await ensure_api_testing_indexes(db)
    await migrate(db)
    await encrypt_plaintext_secrets(db)
    await db.audit_log.create_index([("tenant_id", 1), ("ts", -1)])
    # Long-lived services see the database as whoever is calling at that moment.
    scoped = TenantDatabase(db)
    for service in (settings_manager, git_integration_service):
        service.set_db(scoped)
        service.set_encryption(encryption_service)
    deps.bind(
        db=db,
        client=client,
        settings_manager=settings_manager,
        git_integration_service=git_integration_service,
        encryption_service=encryption_service,
        # One shared orchestrator for autofix, triage and fix recommendations.
        llm_orchestrator=TenantOrchestrator(db=scoped, settings_manager=settings_manager),
    )


async def _scanner_health() -> None:
    from settings.manager import settings_manager
    from utils.scanner_health import check_all_scanners, log_scanner_health_report

    try:
        report = await check_all_scanners(await settings_manager.get_scanner_settings())
    except Exception as exc:  # noqa: BLE001 - health is informational
        logger.warning("Scanner health check failed: %s", exc)
        return
    log_scanner_health_report(report)
    deps.bind(scanner_health_report=report)
    if report.unavailable_count:
        logger.warning(
            "%d scanners are unavailable; scans will report reduced coverage", report.unavailable_count
        )


def _start_postgres() -> bool:
    """Optional Postgres pool, used only by the audit writer (see ADR-015)."""
    if not os.environ.get("POSTGRES_DSN"):
        logger.info("POSTGRES_DSN not set; audit events go to Mongo only")
        return False
    try:
        from db_client import get_engine

        get_engine()  # eager-init so request latency is unaffected
    except Exception as exc:  # noqa: BLE001 - Postgres is optional
        logger.warning("Postgres engine init skipped: %s", exc)
        return False
    logger.info("Postgres engine initialised")
    return True


async def _stop_postgres() -> None:
    try:
        from db_client import dispose_engine

        await dispose_engine()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Postgres dispose failed: %s", exc)


def build_lifespan(client: Any, db: Any):
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from services.dismissal_review import review_mode

        review_mode()  # a typo must stop the boot, not surface at the first dismissal
        await require_database(db)
        await bind_services(client, db)
        from api.sso_setup import check_sso_startup

        await check_sso_startup(app, db)
        await _scanner_health()
        pg_loaded = _start_postgres()
        from services.finding_triage import run_expiry_sweeper
        from services.notify.dispatcher import start_dispatcher
        from services.scan_recovery import start_recovery
        from services.scan_worker import ScanWorker, configured_workers

        recovery = start_recovery(db)
        worker = ScanWorker(db, slots=slots) if (slots := configured_workers()) else None
        if worker:
            await worker.start()
        sweeper = asyncio.create_task(run_expiry_sweeper(db))
        notifier = await start_dispatcher(db)  # None unless the feature is on
        yield
        if notifier:
            await notifier.stop()
        if worker:
            await worker.stop()
        sweeper.cancel()
        recovery.cancel()
        if pg_loaded:
            await _stop_postgres()
        client.close()

    return lifespan
