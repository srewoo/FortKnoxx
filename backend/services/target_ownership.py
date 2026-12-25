"""Proof that whoever asked for more than a passive scan controls the target.

WHY: registering a URL against a repository shows intent, not control. Before
anything that writes, injects or attacks, and before any agent run, is allowed
against a host on the public internet, the operator must show they can publish
a file on it (ADR-021). Targets that only resolve to private addresses are
exempt: they are reachable only from inside the operator's own network, and
the repository must already be marked as allowing private targets.
"""

from __future__ import annotations

import hmac
import ipaddress
import secrets
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import httpx

WELL_KNOWN_PATH = "/.well-known/fortknoxx-verification.txt"
VALID_FOR = timedelta(days=30)
_MAX_BODY = 512


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def new_challenge(target_url: str) -> dict[str, Any]:
    """A fresh challenge for the repository document (``target_verification``)."""
    return {
        "token": f"fortknoxx-verify-{secrets.token_urlsafe(24)}",
        "host": _host(target_url),
        "verified_at": None,
    }


def instructions(challenge: dict[str, Any], target_url: str) -> dict[str, str]:
    parsed = urlparse(target_url)
    return {
        "publish_at": f"{parsed.scheme}://{parsed.netloc}{WELL_KNOWN_PATH}",
        "with_content": challenge["token"],
        "then": "call the check endpoint; the proof is valid for 30 days and only for this host",
    }


def is_internal(target_url: str, resolver: Callable[..., list[Any]] = socket.getaddrinfo) -> bool:
    """True when every address the host resolves to is private."""
    try:
        infos = resolver(_host(target_url), None)
    except OSError:
        return False
    addresses = {info[4][0] for info in infos}
    return bool(addresses) and all(ipaddress.ip_address(a).is_private for a in addresses)


def status(repo: dict[str, Any], target_url: str, *, now: datetime | None = None,
           resolver: Callable[..., list[Any]] = socket.getaddrinfo) -> str:  # fmt: skip
    """``verified`` / ``exempt_private`` / ``unverified`` for this repository and target."""
    if repo.get("allow_private_dast") and is_internal(target_url, resolver):
        return "exempt_private"
    proof = repo.get("target_verification") or {}
    verified_at = proof.get("verified_at")
    if not verified_at or proof.get("host") != _host(target_url):
        return "unverified"
    age = (now or datetime.now(UTC)) - datetime.fromisoformat(verified_at)
    return "verified" if age <= VALID_FOR else "unverified"


def view(repo: dict[str, Any], target_url: str | None) -> dict[str, Any] | None:
    """What the target page shows about proof of control. Resolves the host: call it in a thread.

    The challenge token is left out: it is shown once, when it is issued.
    """
    if not target_url:
        return None
    state = status(repo, target_url)
    proof = repo.get("target_verification") or {}
    same_host = proof.get("host") == _host(target_url)
    out: dict[str, Any] = {"status": state, "host": None, "expires_at": None, "pending": False}
    if state == "verified":
        expires = datetime.fromisoformat(proof["verified_at"]) + VALID_FOR
        out.update(host=proof["host"], expires_at=expires.isoformat())
    elif state == "unverified" and same_host and proof.get("token") and not proof.get("verified_at"):
        out.update(pending=True, publish_at=instructions(proof, target_url)["publish_at"])
    return out


async def check(client: httpx.AsyncClient, target_url: str, challenge: dict[str, Any]) -> bool:
    """Fetch the well-known file through the guarded client and compare it to the token."""
    if challenge.get("host") != _host(target_url) or not challenge.get("token"):
        return False
    parsed = urlparse(target_url)
    try:
        resp = await client.get(f"{parsed.scheme}://{parsed.netloc}{WELL_KNOWN_PATH}", follow_redirects=False)
    except httpx.HTTPError:
        return False
    if resp.status_code != 200:
        return False
    published = resp.text[:_MAX_BODY].strip()
    return hmac.compare_digest(published.encode(), str(challenge["token"]).encode())
