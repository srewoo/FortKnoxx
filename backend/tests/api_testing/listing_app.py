"""Wraps a stub create handler into an application that lists what it holds and keeps the sent text."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from typing import Any

import httpx


def listing_app(
    create: Callable[[dict[str, Any], str], dict[str, Any]], *, delete_status: int = 204
) -> Callable[[httpx.Request], httpx.Response]:
    """``create(body, id)`` answers the record stored, or an ``error``. Every text sent is stored too."""
    records: dict[str, dict[str, Any]] = {}
    ids = itertools.count(1)

    def handle(request: httpx.Request) -> httpx.Response:
        rid = request.url.path.rsplit("/", 1)[1]
        if request.method == "DELETE":
            if delete_status < 300:
                records.pop(rid, None)
            return httpx.Response(delete_status)
        if request.method == "GET":
            if rid in records:
                return httpx.Response(200, json=records[rid])
            return httpx.Response(200, json=list(records.values()))
        body = json.loads(request.content or b"{}")
        record = create(body, f"r{next(ids)}")
        if "error" in record:
            return httpx.Response(400, json=record)
        kept = {k: v for k, v in body.items() if k in ("text", "name", "title", "comment")}
        records[record["id"]] = {**kept, **record}
        return httpx.Response(201, json=records[record["id"]])

    return handle
