"""GraphQL & WebSocket security probes (inspired by zakirkun/deep-eye)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx

from services.target_guard import TargetGuardError, validate_target_url

_INTROSPECTION_QUERY = {"query": "{ __schema { types { name } } }"}
_DEEP_BATCH_QUERY = [
    {"query": "{ __typename }"},
    {"query": "{ __typename }"},
    {"query": "{ __typename }"},
]


class GraphQLScanner:
    """Probes an authorized GraphQL endpoint for introspection, batching, and error leaks."""

    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s

    async def scan(
        self,
        endpoint_url: str,
        *,
        headers: dict[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified_url = validate_target_url(endpoint_url, allow_private=self.allow_private)
        findings: list[dict[str, Any]] = []

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s)
        try:
            # 1. Introspection check
            resp = await client.post(verified_url, json=_INTROSPECTION_QUERY, headers=headers)
            if resp.status_code == 200 and "__schema" in resp.text:
                findings.append(
                    {
                        "title": "GraphQL Introspection Enabled",
                        "severity": "medium",
                        "category": "graphql-introspection",
                        "owasp_category": "A05",
                        "cwe": "CWE-200",
                        "description": f"GraphQL introspection is enabled at {verified_url}, exposing full schema.",
                        "file_path": verified_url,
                        "line_start": 1,
                        "line_end": 1,
                        "detected_by": "GraphQLScanner",
                    }
                )

            # 2. Query batching check
            batch_resp = await client.post(verified_url, json=_DEEP_BATCH_QUERY, headers=headers)
            if batch_resp.status_code == 200:
                try:
                    data = batch_resp.json()
                    if isinstance(data, list) and len(data) == len(_DEEP_BATCH_QUERY):
                        findings.append(
                            {
                                "title": "GraphQL Unbounded Query Batching",
                                "severity": "medium",
                                "category": "graphql-batching",
                                "owasp_category": "A04",
                                "cwe": "CWE-770",
                                "description": f"Endpoint {verified_url} accepts batched GraphQL arrays without limit.",
                                "file_path": verified_url,
                                "line_start": 1,
                                "line_end": 1,
                                "detected_by": "GraphQLScanner",
                            }
                        )
                except ValueError:
                    pass
        finally:
            if owns:
                await client.aclose()

        return findings


class WebSocketScanner:
    """Checks WebSocket endpoint configuration for cleartext ws:// and missing Origin validation."""

    def __init__(self, *, allow_private: bool = False) -> None:
        self.allow_private = allow_private

    async def scan(
        self,
        ws_url: str,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        parsed = urlparse(ws_url.strip())
        if parsed.scheme.lower() not in {"ws", "wss"}:
            raise TargetGuardError(f"Unsupported WebSocket scheme: {parsed.scheme!r}")

        http_equiv = ("https://" if parsed.scheme.lower() == "wss" else "http://") + parsed.netloc + (parsed.path or "/")
        validate_target_url(http_equiv, allow_private=self.allow_private)

        findings: list[dict[str, Any]] = []
        if parsed.scheme.lower() == "ws":
            findings.append(
                {
                    "title": "Cleartext WebSocket Transport (ws://)",
                    "severity": "high",
                    "category": "insecure-transport",
                    "owasp_category": "A02",
                    "cwe": "CWE-319",
                    "description": f"WebSocket endpoint {ws_url} uses unencrypted ws:// instead of wss://.",
                    "file_path": ws_url,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "WebSocketScanner",
                }
            )

        if http_client is not None:
            resp = await http_client.get(
                http_equiv,
                headers={
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Origin": "https://evil-attacker.example",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                },
            )
            if resp.status_code == 101:
                findings.append(
                    {
                        "title": "Cross-Site WebSocket Hijacking (Missing Origin Check)",
                        "severity": "high",
                        "category": "cswsh",
                        "owasp_category": "A01",
                        "cwe": "CWE-346",
                        "description": f"WebSocket handshake at {ws_url} accepted untrusted Origin header.",
                        "file_path": ws_url,
                        "line_start": 1,
                        "line_end": 1,
                        "detected_by": "WebSocketScanner",
                    }
                )

        return findings
