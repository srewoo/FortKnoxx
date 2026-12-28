"""A code scan stores what the repository's API description says each write route accepts (ADR-023)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from services.scan_pipeline import collect
from tests.api.memdb import MemDB

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/api/notes": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"subject": {"type": "string"}}}
                        }
                    }
                },
                "responses": {"201": {"description": "made"}},
            }
        }
    },
}


@pytest.mark.asyncio
async def test_should_store_request_shapes_when_the_route_inventory_is_refreshed(tmp_path):
    (tmp_path / "openapi.json").write_text(json.dumps(SPEC))
    db = MemDB()

    await collect.refresh_route_inventory(db, SimpleNamespace(repo_id="r", repo_path=str(tmp_path)))

    stored = await db.api_request_shapes.find({"repo_id": "r"}).to_list(10)
    assert [(d["method"], d["template"], d["source"]) for d in stored] == [("POST", "/api/notes", "spec")]
