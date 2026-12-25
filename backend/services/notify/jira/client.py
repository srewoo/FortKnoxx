"""The Jira REST calls both flavours share (ADR-031). Sources: tests/notify/fakes/jira.py.

Nothing Jira answers is trusted: ids are checked before they enter a URL, and a
failure is one of our own codes, never Jira's text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote, urlencode

from services.notify.models import SendResult
from services.notify.outbound import Outbound

_ID = re.compile(r"[0-9]{1,20}")
_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,39}-[0-9]{1,12}")
_PAGES = 40

# (holds finding text, text). Untrusted text is neutralised by the flavour.
Blocks = Sequence[tuple[bool, str]]


class JiraError(Exception):
    def __init__(self, result: SendResult) -> None:
        super().__init__(result.code)
        self.result = result


def _bad() -> JiraError:
    return JiraError(SendResult("retry", "bad_response"))


def checked_id(value: Any) -> str:
    text = str(value or "")
    if not _ID.fullmatch(text):
        raise _bad()
    return text


class JiraClient:
    version: str
    search_path: str

    def __init__(self, api_base: str, authorization: str, outbound: Outbound) -> None:
        self.base = f"{api_base.rstrip('/')}/rest/api/{self.version}"
        self.authorization, self.outbound = authorization, outbound

    def rich(self, blocks: Blocks) -> Any:
        raise NotImplementedError

    def user_id(self, user: Mapping[str, Any] | None) -> str:
        raise NotImplementedError

    def next_page(self, answer: Mapping[str, Any], seen: int) -> dict[str, str] | None:
        raise NotImplementedError

    async def _call(
        self, method: str, path: str, *, params: Mapping[str, Any] | None = None, body: Any = None
    ) -> dict[str, Any]:
        url = f"{self.base}/{path}" + (f"?{urlencode(params)}" if params else "")
        headers = {"Authorization": self.authorization, "Accept": "application/json"}
        content = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            content = json.dumps(body).encode()
        result, raw = await self.outbound.call(
            "jira", method, url, content=content, headers=headers, require_https=True
        )
        if result.outcome != "delivered":
            raise JiraError(result)
        try:
            answer = json.loads(raw or b"{}")
        except ValueError as exc:  # not JSON, or cut off at the size limit
            raise _bad() from exc
        if not isinstance(answer, dict):
            raise _bad()
        return answer

    async def myself(self) -> str:
        if not (found := self.user_id(await self._call("GET", "myself"))):
            raise _bad()
        return found

    async def _pages(self, path: str, *names: str) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for _ in range(_PAGES):
            answer = await self._call("GET", path, params={"startAt": len(entries), "maxResults": 50})
            page = next((answer[n] for n in names if isinstance(answer.get(n), list)), None)
            if page is None:
                raise _bad()
            entries += [e for e in page if isinstance(e, dict)]
            if not page or len(entries) >= int(answer.get("total") or 0):
                return entries
        raise _bad()

    async def issue_types(self, project: str) -> list[dict[str, Any]]:
        path = f"issue/createmeta/{quote(project, safe='')}/issuetypes"
        return await self._pages(path, "issueTypes", "values")

    async def fields(self, project: str, type_id: Any) -> list[dict[str, Any]]:
        path = f"issue/createmeta/{quote(project, safe='')}/issuetypes/{checked_id(type_id)}"
        return await self._pages(path, "fields", "results", "values")

    async def create(self, fields: Mapping[str, Any]) -> tuple[str, str]:
        answer = await self._call("POST", "issue", body={"fields": dict(fields)})
        key = str(answer.get("key") or "")
        if not _KEY.fullmatch(key):
            raise _bad()
        return checked_id(answer.get("id")), key

    async def search(self, jql: str, fields: str) -> list[dict[str, Any]]:
        """Every page. ``fields`` is always sent: Cloud returns only ids without it."""
        issues: list[dict[str, Any]] = []
        page: dict[str, str] = {}
        for _ in range(_PAGES):
            params = {"jql": jql, "fields": fields, "maxResults": 100, **page}
            answer = await self._call("GET", self.search_path, params=params)
            found = answer.get("issues")
            if not isinstance(found, list):
                raise _bad()
            issues += [i for i in found if isinstance(i, dict) and isinstance(i.get("fields"), dict)]
            following = self.next_page(answer, len(issues)) if found else None
            if following is None:
                return issues
            page = following
        raise _bad()

    async def get_issue(self, issue_id: str, fields: str) -> dict[str, Any]:
        answer = await self._call("GET", f"issue/{checked_id(issue_id)}", params={"fields": fields})
        if not isinstance(answer.get("fields"), dict):
            raise _bad()
        return answer

    async def comment(self, issue_id: str, blocks: Blocks) -> None:
        await self._call("POST", f"issue/{checked_id(issue_id)}/comment", body={"body": self.rich(blocks)})

    @staticmethod
    def issue_ref(issue: Mapping[str, Any]) -> tuple[str, str]:
        key = str(issue.get("key") or "")
        if not _KEY.fullmatch(key):
            raise _bad()
        return checked_id(issue.get("id")), key
