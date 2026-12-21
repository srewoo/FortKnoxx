"""Serve every ``/api/...`` route under ``/api/v1/...`` as well (SIE spec §7).

WHY a path-rewriting ASGI middleware rather than mounting the routers twice:
one route table means auth dependencies, rate limits and OpenAPI stay
defined once, and ``/api`` keeps working for existing clients. New clients
(CI templates, MCP server, SDKs) should use ``/api/v1``.
"""

from __future__ import annotations

from typing import Any

_V1 = "/api/v1"


class ApiV1AliasMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") in {"http", "websocket"}:
            path: str = scope.get("path", "")
            if path == _V1 or path.startswith(_V1 + "/"):
                scope = dict(scope)
                scope["path"] = "/api" + path[len(_V1) :]
                raw = scope.get("raw_path")
                if isinstance(raw, bytes) and raw.startswith(_V1.encode()):
                    scope["raw_path"] = b"/api" + raw[len(_V1) :]
        await self.app(scope, receive, send)
