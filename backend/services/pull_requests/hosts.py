"""GitHub and GitLab: commit status, one summary comment, comments on lines."""

from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from services.git_tokens import api_host, git_host

logger = logging.getLogger(__name__)

STATUS_NAME = "FortKnoxx"
_PAGES = 5


class HostError(RuntimeError):
    """The Git host refused. The message is safe to show to the user."""


@dataclass(frozen=True)
class PullRequestInfo:
    base: str  # branch the pull request merges into
    head_sha: str


def full_name(repo: dict[str, Any]) -> str:
    """``group/project``, which older records lack."""
    path = re.sub(r"^(?:https?://[^/]+/|[^@]+@[^:]+:)", "", repo["url"])
    return repo.get("full_name") or path.strip("/").removesuffix(".git")


class Host(ABC):
    """One pull request on its Git host. ``state``: pending, success, failure or error."""

    api: str

    def __init__(self, client: httpx.AsyncClient, repo: dict[str, Any], pull: dict[str, Any]) -> None:
        self.client, self.repo, self.number, self.sha = client, repo, pull.get("number"), pull.get("head_sha")

    @property
    @abstractmethod
    def headers(self) -> dict[str, str]: ...
    @abstractmethod
    async def pull_request(self) -> PullRequestInfo: ...
    @abstractmethod
    async def set_status(self, state: str, text: str, url: str | None) -> None: ...
    @abstractmethod
    async def comments(self) -> list[dict[str, Any]]: ...
    @abstractmethod
    async def save_comment(self, body: str, comment_id: Any | None) -> None: ...
    @abstractmethod
    async def line_comments(self) -> list[str]: ...
    @abstractmethod
    async def comment_on_line(self, body: str, path: str, line: int) -> None: ...

    async def call(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = await self.client.request(method, f"{self.api}{path}", headers=self.headers, **kwargs)
        except httpx.HTTPError as exc:
            raise HostError(f"The Git server could not be reached ({type(exc).__name__})") from exc
        if response.status_code in (401, 403, 404):
            raise HostError(
                "The Git server refused: the token needs permission to write commit statuses and comments"
            )
        if response.status_code >= 400:
            raise HostError(f"The Git server answered with an error ({response.status_code})")
        try:
            return response.json() if response.content else None
        except ValueError as exc:
            raise HostError("The Git server sent an answer that is not JSON") from exc

    async def pages(self, path: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for page in range(1, _PAGES + 1):
            batch = await self.call("GET", path, params={"per_page": 100, "page": page})
            found += batch
            if len(batch) < 100:
                break
        return found


class GitHub(Host):
    def __init__(
        self, client: httpx.AsyncClient, repo: dict[str, Any], pull: dict[str, Any], token: str
    ) -> None:
        super().__init__(client, repo, pull)
        host = git_host(repo["url"])
        self.api = (
            "https://api.github.com"
            if host == "github.com"
            else f"https://{api_host(repo['url']) or host}/api/v3"
        )
        self.token, self.root = token, f"/repos/{quote(full_name(repo))}"

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json"}

    async def pull_request(self) -> PullRequestInfo:
        found = await self.call("GET", f"{self.root}/pulls/{self.number}")
        return PullRequestInfo(found["base"]["ref"], found["head"]["sha"])

    async def set_status(self, state: str, text: str, url: str | None) -> None:
        body = {"state": state, "description": text[:140], "context": STATUS_NAME}
        await self.call(
            "POST", f"{self.root}/statuses/{self.sha}", json=body | ({"target_url": url} if url else {})
        )

    async def comments(self) -> list[dict[str, Any]]:
        return await self.pages(f"{self.root}/issues/{self.number}/comments")

    async def save_comment(self, body: str, comment_id: Any | None) -> None:
        if comment_id:
            await self.call("PATCH", f"{self.root}/issues/comments/{comment_id}", json={"body": body})
        else:
            await self.call("POST", f"{self.root}/issues/{self.number}/comments", json={"body": body})

    async def line_comments(self) -> list[str]:
        return [str(c.get("body")) for c in await self.pages(f"{self.root}/pulls/{self.number}/comments")]

    async def comment_on_line(self, body: str, path: str, line: int) -> None:
        where = {"commit_id": self.sha, "path": path, "line": line, "side": "RIGHT"}
        await self.call("POST", f"{self.root}/pulls/{self.number}/comments", json={"body": body, **where})


class GitLab(Host):
    _STATES = {"success": "success", "pending": "pending", "failure": "failed", "error": "failed"}

    def __init__(
        self, client: httpx.AsyncClient, repo: dict[str, Any], pull: dict[str, Any], token: str
    ) -> None:
        super().__init__(client, repo, pull)
        self.api, self.token = f"https://{api_host(repo['url']) or git_host(repo['url'])}/api/v4", token
        self.root = f"/projects/{quote(full_name(repo), safe='')}"
        self.merge_request = f"{self.root}/merge_requests/{self.number}"
        self._diff: dict[str, str] | None = None

    @property
    def headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self.token}

    async def pull_request(self) -> PullRequestInfo:
        found = await self.call("GET", self.merge_request)
        return PullRequestInfo(found["target_branch"], found["sha"])

    async def set_status(self, state: str, text: str, url: str | None) -> None:
        body = {"state": self._STATES[state], "description": text[:255], "name": STATUS_NAME}
        await self.call(
            "POST", f"{self.root}/statuses/{self.sha}", json=body | ({"target_url": url} if url else {})
        )

    async def comments(self) -> list[dict[str, Any]]:
        return await self.pages(f"{self.merge_request}/notes")

    async def save_comment(self, body: str, comment_id: Any | None) -> None:
        if comment_id:
            await self.call("PUT", f"{self.merge_request}/notes/{comment_id}", json={"body": body})
        else:
            await self.call("POST", f"{self.merge_request}/notes", json={"body": body})

    async def line_comments(self) -> list[str]:
        return [str(c.get("body")) for c in await self.comments()]

    async def comment_on_line(self, body: str, path: str, line: int) -> None:
        if self._diff is None:
            self._diff = (await self.call("GET", self.merge_request) or {}).get("diff_refs")
        if not self._diff:  # GitLab is still preparing the merge request
            raise HostError("GitLab does not know the changed lines yet")
        position = {
            **self._diff,
            "position_type": "text",
            "new_path": path,
            "old_path": path,
            "new_line": line,
        }
        await self.call(
            "POST", f"{self.merge_request}/discussions", json={"body": body, "position": position}
        )


def host_for(client: httpx.AsyncClient, repo: dict[str, Any], pull: dict[str, Any], token: str) -> Host:
    kind = GitHub if repo.get("provider") == "github" else GitLab
    return kind(client, repo, pull, token)
