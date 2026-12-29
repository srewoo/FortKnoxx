"""Find and open pull requests (GitHub) and merge requests (GitLab).

Shapes and permissions follow the current references:
  https://docs.github.com/en/rest/pulls/pulls
  https://docs.gitlab.com/api/merge_requests/
  https://docs.gitlab.com/user/project/merge_requests/drafts/
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from services.git_tokens import api_host, git_host
from services.pull_requests.hosts import full_name

PERMISSIONS = {
    "github": "A fine-grained token needs Contents: write and Pull requests: write on this repository "
    "(a classic token needs the repo scope).",
    "gitlab": "The token needs the api scope and at least the Developer role in this project.",
}


class HostError(RuntimeError):
    """The Git host refused. The message is safe to show to the user."""


@dataclass(frozen=True)
class Target:
    kind: str  # "github" or "gitlab"
    git_url: str
    api: str
    project: str  # owner/name, or group/sub/name


@dataclass(frozen=True)
class Opened:
    url: str
    number: int
    draft: bool
    head_sha: str
    state: str


def target_for(repo: dict[str, Any]) -> Target:
    url, host = str(repo.get("url")), git_host(repo.get("url")) or ""
    address = api_host(url)
    if not host or not address:
        raise HostError("Pull requests need the repository to be added with an https address")
    provider = repo.get("provider")
    if provider == "github" or host == "github.com":
        api = "https://api.github.com" if host == "github.com" else f"https://{address}/api/v3"
        return Target("github", url, api, full_name(repo))
    if provider == "gitlab" or "gitlab" in host:
        return Target("gitlab", url, f"https://{address}/api/v4", full_name(repo))
    raise HostError("FortKnoxx cannot tell whether this repository is on GitHub or GitLab")


def _message(response: httpx.Response) -> str:
    try:
        return str(response.json())
    except ValueError:
        return ""


async def _call(client: httpx.AsyncClient, target: Target, token: str, method: str, **kwargs: Any) -> Any:
    github = target.kind == "github"
    headers = (
        {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        if github
        else {"PRIVATE-TOKEN": token}
    )
    path = f"/repos/{quote(target.project)}/pulls" if github else (
        f"/projects/{quote(target.project, safe='')}/merge_requests"
    )  # fmt: skip
    try:
        response = await client.request(method, f"{target.api}{path}", headers=headers, **kwargs)
    except httpx.HTTPError as exc:
        raise HostError(f"The Git server could not be reached ({type(exc).__name__}).") from exc
    if response.status_code in (401, 403, 404):
        raise HostError(f"The Git server refused ({response.status_code}). {PERMISSIONS[target.kind]}")
    if response.status_code == 422 and "Draft pull requests are not supported" in _message(response):
        raise DraftsUnsupported("Draft pull requests are not supported here.")
    if response.status_code not in (200, 201):
        raise HostError(f"The Git server answered with an error ({response.status_code}).")
    try:
        return response.json()
    except ValueError as exc:
        raise HostError("The Git server sent an answer that is not JSON.") from exc


class DraftsUnsupported(HostError):
    pass


def _opened(target: Target, found: Any) -> Opened:
    try:
        if target.kind == "github":
            url, number, sha = found["html_url"], found["number"], found["head"]["sha"]
        else:
            url, number, sha = found["web_url"], found["iid"], found["sha"]
        if not str(url).startswith("https://"):
            raise HostError("The Git server sent a link that is not an https address.")
        return Opened(str(url), int(number), bool(found.get("draft")), str(sha), str(found.get("state")))
    except (KeyError, TypeError, ValueError) as exc:
        raise HostError("The Git server sent an unexpected answer.") from exc


async def find(client: httpx.AsyncClient, target: Target, token: str, branch: str) -> Opened | None:
    """The request already made from ``branch``, open ones first."""
    if target.kind == "github":
        params = {"head": f"{target.project.split('/')[0]}:{branch}", "state": "all"}
    else:
        params = {"source_branch": branch, "state": "all"}
    found = [_opened(target, one) for one in await _call(client, target, token, "GET", params=params)]
    return next(iter(sorted(found, key=lambda o: o.state not in ("open", "opened"))), None)


async def create(
    client: httpx.AsyncClient, target: Target, token: str, *, branch: str, base: str, title: str, body: str
) -> Opened:
    """A draft, or an ordinary request where the host has no drafts."""
    if target.kind == "gitlab":
        sent: dict[str, Any] = {"source_branch": branch, "target_branch": base,
                                "title": f"Draft: {title}", "description": body}  # fmt: skip
        return _opened(target, await _call(client, target, token, "POST", json=sent))
    sent = {"title": title, "head": branch, "base": base, "body": body, "draft": True}
    try:
        return _opened(target, await _call(client, target, token, "POST", json=sent))
    except DraftsUnsupported:
        return _opened(target, await _call(client, target, token, "POST", json=sent | {"draft": False}))
