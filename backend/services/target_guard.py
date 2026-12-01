"""SIE-grade target ownership and SSRF guardrails for DAST/runtime scans."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse


class TargetGuardError(ValueError):
    """Raised when a target URL or asset fails SSRF or ownership checks."""


_ALLOWED_SCHEMES = {"http", "https"}
_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}


def _is_blocked_ip(ip_str: str, *, allow_private: bool) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    return not allow_private and (addr.is_private or addr.is_reserved)


def validate_target_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: set[str] | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Validate that `url` is a safe HTTP(S) target and does not resolve to blocked IPs."""
    if not url or not isinstance(url, str):
        raise TargetGuardError("Target URL must be a non-empty string")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise TargetGuardError(f"Unsupported URL scheme: {parsed.scheme!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise TargetGuardError("Target URL is missing a hostname")

    if hostname in _BLOCKED_HOSTNAMES and not allow_private:
        raise TargetGuardError(f"Blocked internal hostname: {hostname}")

    if allowed_hosts is not None and hostname not in {h.lower() for h in allowed_hosts}:
        raise TargetGuardError(f"Target host {hostname!r} is not in the registered allowlist")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    # Check literal IP first so we don't rely solely on DNS.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if _is_blocked_ip(hostname, allow_private=allow_private):
            raise TargetGuardError(f"Target IP {hostname} is blocked by SSRF policy")
        return url.strip()

    resolve_fn = resolver or socket.getaddrinfo
    try:
        infos = resolve_fn(hostname, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise TargetGuardError(f"Failed to resolve target host {hostname!r}: {exc}") from exc

    if not infos:
        raise TargetGuardError(f"No DNS records resolved for target host {hostname!r}")

    for info in infos:
        sockaddr = info[4]
        resolved_ip = sockaddr[0]
        if _is_blocked_ip(resolved_ip, allow_private=allow_private):
            raise TargetGuardError(
                f"Target host {hostname!r} resolved to blocked IP {resolved_ip}"
            )

    return url.strip()


async def verify_registered_dast_target(
    db: Any,
    repo_id: str,
    target_url: str | None = None,
    *,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Ensure `repo_id` is registered and `target_url` matches its allowlisted host."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise TargetGuardError(f"Repository {repo_id!r} is not registered")

    registered_url = repo.get("target_url") or repo.get("dast_url") or repo.get("url")
    if not registered_url:
        raise TargetGuardError(f"Repository {repo_id!r} has no registered target_url")

    registered_host = (urlparse(str(registered_url)).hostname or "").lower()
    candidate = target_url or str(registered_url)
    candidate_host = (urlparse(candidate).hostname or "").lower()

    if registered_host and candidate_host != registered_host:
        raise TargetGuardError(
            f"Target host {candidate_host!r} does not match registered host {registered_host!r}"
        )

    verified = validate_target_url(
        candidate,
        allow_private=allow_private or bool(repo.get("allow_private_dast")),
        allowed_hosts={registered_host} if registered_host else None,
        resolver=resolver,
    )
    return repo, verified
