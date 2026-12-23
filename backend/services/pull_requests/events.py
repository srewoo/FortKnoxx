"""Read the webhook of GitHub and GitLab: is it genuine, and what does it ask for."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

_ZERO = "0" * 40


@dataclass(frozen=True)
class PullRequestEvent:
    project_id: str
    number: int
    base_ref: str
    head_ref: str
    head_sha: str


@dataclass(frozen=True)
class PushEvent:
    project_id: str
    branch: str


def is_genuine(headers: Mapping[str, str], body: bytes, secret: str) -> bool:
    """GitHub signs the body, GitLab sends the secret itself."""
    if not secret:
        return False
    signature, token = headers.get("x-hub-signature-256"), headers.get("x-gitlab-token")
    if signature:
        expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected.encode(), signature.encode())
    return bool(token) and hmac.compare_digest(secret.encode(), token.encode())


def _github(kind: str, data: dict[str, Any]) -> PullRequestEvent | PushEvent | None:
    project = str((data.get("repository") or {}).get("id"))
    if kind == "pull_request" and data.get("action") in (
        "opened",
        "synchronize",
        "reopened",
        "ready_for_review",
    ):
        pull = data["pull_request"]
        return PullRequestEvent(
            project, int(data["number"]), pull["base"]["ref"], pull["head"]["ref"], pull["head"]["sha"]
        )
    if kind == "push" and data.get("ref", "").startswith("refs/heads/") and not data.get("deleted"):
        return PushEvent(project, data["ref"].removeprefix("refs/heads/"))
    return None


def _gitlab(kind: str, data: dict[str, Any]) -> PullRequestEvent | PushEvent | None:
    project = str((data.get("project") or {}).get("id"))
    if kind == "Merge Request Hook":
        merge = data["object_attributes"]
        # "update" also reports changed titles and labels; only new commits have an oldrev.
        if merge.get("action") in ("open", "reopen") or (
            merge.get("action") == "update" and merge.get("oldrev")
        ):
            return PullRequestEvent(
                project,
                int(merge["iid"]),
                merge["target_branch"],
                merge["source_branch"],
                merge["last_commit"]["id"],
            )
    if kind == "Push Hook" and data.get("ref", "").startswith("refs/heads/") and data.get("after") != _ZERO:
        return PushEvent(project, data["ref"].removeprefix("refs/heads/"))
    return None


def read_event(headers: Mapping[str, str], data: Any) -> PullRequestEvent | PushEvent | None:
    """None for events that need no scan. Raises ValueError if the payload isn't what it claims."""
    try:
        if kind := headers.get("x-github-event"):
            return _github(kind, data)
        return _gitlab(headers.get("x-gitlab-event", ""), data)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("unexpected webhook payload") from exc
