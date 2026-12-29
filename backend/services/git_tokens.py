"""Which saved Git connection (Settings > Git Integrations) belongs to a repository URL."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from services.stored_secrets import unseal

_DEFAULT_HOSTS = {"github": "github.com", "gitlab": "gitlab.com"}
_SSH_URL = re.compile(r"^[\w.-]+@([\w.-]+):")


def git_host(url: str | None) -> str | None:
    """Lower-case host of an https or ``git@host:path`` URL, without ``www.``."""
    text = (url or "").strip()
    ssh = _SSH_URL.match(text)
    try:
        host = ssh.group(1) if ssh else urlsplit(text).hostname
    except ValueError:
        return None
    return host.lower().removeprefix("www.") if host else None


def api_host(url: str | None) -> str:
    """``host[:port]`` exactly as an https address names it: a token goes to no other server."""
    try:
        parts = urlsplit((url or "").strip())
        name, port = parts.hostname, parts.port
    except ValueError:
        return ""
    if parts.scheme != "https" or not name:
        return ""
    return f"{name}:{port}" if port and port != 443 else name


async def connection_for_url(git, url: str) -> Any | None:
    """The connected integration for exactly this URL's host, or None.

    The host must match exactly: a saved token must never reach another server.
    """
    host = git_host(url)
    if not host:
        return None
    for item in await git.get_integrations():
        saved_host = git_host(item.base_url) if item.base_url else _DEFAULT_HOSTS.get(item.provider.value)
        if item.is_connected and saved_host == host:
            return item
    return None


async def clone_token(git, repo: dict[str, Any]) -> str | None:
    """Token to clone ``repo`` with: its own, else the saved connection it was added through.

    Looked up for every clone, so a token renewed in Settings works at once.
    Public repositories were added without a token and stay that way: an
    expired saved token would make their clone fail. Raises UnreadableSecretError if its own token can't be decrypted.
    """
    if repo.get("access_token"):
        return unseal(repo["access_token"])
    if repo.get("added_via") != "git_integration":
        return None
    connection = await connection_for_url(git, repo["url"])
    if connection is None:
        return None
    saved = await git.get_integration(connection.provider, connection.name)
    return saved.get("access_token") if saved else None
