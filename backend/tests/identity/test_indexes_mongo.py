"""The indexes an in-memory database cannot show: uniqueness and expiry.

Runs when ``FORTKNOXX_TEST_MONGO_URL`` is set (CI does), in a database of its own.
"""

from __future__ import annotations

import os
import uuid

import pytest

URL = os.environ.get("FORTKNOXX_TEST_MONGO_URL")
pytestmark = pytest.mark.skipif(not URL, reason="FORTKNOXX_TEST_MONGO_URL is not set")


@pytest.mark.asyncio
async def test_should_keep_identities_unique_and_expire_sessions_and_states():
    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo.errors import DuplicateKeyError

    from services.identity_indexes import ensure_identity_indexes

    client = AsyncIOMotorClient(URL, serverSelectionTimeoutMS=3000)
    name = f"fk_identity_{uuid.uuid4().hex[:8]}"
    try:
        db = client[name]
        await ensure_identity_indexes(db)
        await db.users.insert_one({"_id": "a", "issuer": "i", "subject": "s"})
        with pytest.raises(DuplicateKeyError):
            await db.users.insert_one({"_id": "b", "issuer": "i", "subject": "s"})
        for collection in ("sessions", "oidc_states"):
            indexes = await db[collection].index_information()
            assert any(i.get("expireAfterSeconds") == 0 for i in indexes.values()), collection
    finally:
        await client.drop_database(name)
        client.close()
