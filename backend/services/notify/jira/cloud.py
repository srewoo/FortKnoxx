"""Jira Cloud: REST v3, e-mail and API token, text as Atlassian Document Format."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

from services.notify.jira.client import Blocks, JiraClient
from services.notify.outbound import Outbound


class CloudJira(JiraClient):
    version = "3"
    search_path = "search/jql"  # the older /search is being removed

    def __init__(self, api_base: str, email: str, token: str, outbound: Outbound) -> None:
        basic = base64.b64encode(f"{email}:{token}".encode()).decode()
        super().__init__(api_base, f"Basic {basic}", outbound)

    def rich(self, blocks: Blocks) -> dict[str, Any]:
        """Text nodes only, so nothing in a finding can become a mention or a link."""
        lines = [line for _, text in blocks for line in text.split("\n") if line.strip()]
        content = [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in lines]
        return {"type": "doc", "version": 1, "content": content}

    def user_id(self, user: Mapping[str, Any] | None) -> str:
        return str((user or {}).get("accountId") or "")

    def next_page(self, answer: Mapping[str, Any], seen: int) -> dict[str, str] | None:
        token = answer.get("nextPageToken")
        return {"nextPageToken": str(token)} if token else None
