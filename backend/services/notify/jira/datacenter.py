"""Jira Data Center: REST v2, personal access token, text as wiki markup."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from services.notify.jira.client import Blocks, JiraClient
from services.notify.outbound import Outbound


def _no_braces(text: str) -> str:
    # Every brace, not the macro's name: taking "{noformat}" out once can be nested around.
    return text.replace("{", "").replace("}", "")


class DataCenterJira(JiraClient):
    version = "2"
    search_path = "search"

    def __init__(self, api_base: str, token: str, outbound: Outbound) -> None:
        super().__init__(api_base, f"Bearer {token}", outbound)

    def rich(self, blocks: Blocks) -> str:
        parts = [
            f"{{noformat}}\n{_no_braces(text)}\n{{noformat}}" if untrusted else text
            for untrusted, text in blocks
            if text
        ]
        return "\n\n".join(parts)

    def user_id(self, user: Mapping[str, Any] | None) -> str:
        return str((user or {}).get("key") or (user or {}).get("name") or "")

    def next_page(self, answer: Mapping[str, Any], seen: int) -> dict[str, str] | None:
        return {"startAt": str(seen)} if seen < int(answer.get("total") or 0) else None
