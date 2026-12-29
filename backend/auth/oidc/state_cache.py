"""Authlib's state store in Mongo, so every API process can finish any sign-in."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from ..sessions import aware


class MongoStateCache:
    def __init__(self, database: Callable[[], Any]) -> None:
        self._database = database  # bound at startup, after this object is built

    async def get(self, key: str) -> str | None:
        doc = await self._database().oidc_states.find_one({"_id": key})
        if not doc or aware(doc["expires_at"]) <= datetime.now(UTC):
            return None
        return doc["value"]

    async def set(self, key: str, value: str, expires: int) -> None:
        until = datetime.now(UTC) + timedelta(seconds=expires)
        await self._database().oidc_states.update_one(
            {"_id": key}, {"$set": {"value": value, "expires_at": until}}, upsert=True
        )

    async def delete(self, key: str) -> None:
        await self._database().oidc_states.delete_one({"_id": key})
