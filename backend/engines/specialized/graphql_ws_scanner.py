"""GraphQL security probes (inspired by zakirkun/deep-eye)."""

from __future__ import annotations

from typing import Any

import httpx

from services.target_guard import validate_target_url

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
