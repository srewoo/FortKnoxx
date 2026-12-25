"""A real MongoDB per test, and destinations to send to.

The queue needs unique indexes, sorted claims and TTL, which the in-memory
stand-in does not have. Runs when ``FORTKNOXX_TEST_MONGO_URL`` is set (CI does).
"""

from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager

import httpx
import pytest
from motor.motor_asyncio import AsyncIOMotorClient

from auth.models import UserRole
from auth.principal import Principal
from db_client.tenant_scope import TenantDatabase
from services.notify import queue
from services.notify.config import DestinationInput, create
from services.notify.outbound import Outbound

URL = os.environ.get("FORTKNOXX_TEST_MONGO_URL")
needs_mongo = pytest.mark.skipif(not URL, reason="FORTKNOXX_TEST_MONGO_URL is not set")
PUBLIC = "93.184.216.34"
HOOK = "https://hooks.slack.com/services/" + "T000/B000/MADEUPSECRETPART"


@asynccontextmanager
async def real_db():
    client = AsyncIOMotorClient(URL, serverSelectionTimeoutMS=5000)
    name = f"fortknoxx_notify_{uuid.uuid4().hex[:12]}"
    try:
        await queue.ensure_indexes(client[name])
        yield client[name]
    finally:
        await client.drop_database(name)
        client.close()


def scoped(raw, tenant: str = "default") -> TenantDatabase:
    return TenantDatabase(raw, Principal(token_id="test", tenant_id=tenant, role=UserRole.ADMIN))


class _NoNetwork(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"a test tried to send to {request.url.host} without a fake behind it")


def outbound(address: str = PUBLIC, **kwargs) -> Outbound:
    kwargs.setdefault("inner", _NoNetwork())
    return Outbound(resolver=lambda host, port: [address], **kwargs)


def slack(**extra) -> DestinationInput:
    rules = [{"events": ["scan.incomplete", "finding.new_high", "dismissal.review_requested"]}]
    base = {"name": "team channel", "kind": "slack", "config": {}, "secret": HOOK, "rules": rules}
    return DestinationInput(**{**base, **extra})


def webhook(**extra) -> DestinationInput:
    rules = [{"events": ["scan.incomplete", "finding.new_high"]}]
    base = {"name": "siem", "kind": "webhook", "config": {"url": "https://siem.example.com/in"},
            "secret": "made-up-signing-secret", "rules": rules}  # fmt: skip
    return DestinationInput(**{**base, **extra})


async def add(db, data: DestinationInput):
    return await create(db, data, outbound=outbound())


async def repo(raw, repo_id: str = "r1", tenant: str = "default") -> None:
    await raw.repositories.insert_one({"id": repo_id, "tenant_id": tenant, "name": f"name-{repo_id}"})
