"""The trend must count findings whose date was stored as text, which code scans do.

Needs a real MongoDB: a text date never compares equal-or-later to a date there,
and the in-memory stand-in does not reproduce that. Runs when
``FORTKNOXX_TEST_MONGO_URL`` is set (CI does), in a database of its own.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import uuid

import pytest
from motor.motor_asyncio import AsyncIOMotorClient

from api.routes.trends import findings_trend

URL = os.environ.get("FORTKNOXX_TEST_MONGO_URL")
pytestmark = pytest.mark.skipif(not URL, reason="FORTKNOXX_TEST_MONGO_URL is not set")


def _trend(findings: list[dict]) -> list[dict]:
    async def main():
        client = AsyncIOMotorClient(URL, serverSelectionTimeoutMS=5000)
        name = f"fortknoxx_test_{uuid.uuid4().hex[:12]}"
        try:
            await client[name].vulnerabilities.insert_many(findings)
            return (await findings_trend("r", days=30, db=client[name]))["series"]
        finally:
            await client.drop_database(name)
            client.close()

    return asyncio.run(main())


def test_should_count_findings_whose_date_is_text_or_a_date():
    now = dt.datetime.now(dt.UTC)
    day = now.strftime("%Y-%m-%d")
    old = now - dt.timedelta(days=90)

    series = _trend(
        [
            {"repo_id": "r", "fingerprint": "code", "created_at": now.isoformat()},  # code scans store text
            {"repo_id": "r", "fingerprint": "live", "created_at": now},  # live tests store a date
            {"repo_id": "r", "fingerprint": "old-text", "created_at": old.isoformat()},
            {"repo_id": "r", "fingerprint": "old-date", "created_at": old},
            {"repo_id": "other", "fingerprint": "elsewhere", "created_at": now},
        ]
    )

    assert series == [{"day": day, "introduced_count": 2}]
