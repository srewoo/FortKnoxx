"""SIE-grade target ownership and SSRF guardrails for DAST/runtime scans."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from services.target_url import TargetGuardError, canonical_url, origin_of, plain_address

_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}


_NEVER = "never allowed for live tests; the private-address setting does not change this"
_PRIVATE = "refused unless the private-address setting is on for this repository"


def _refusal(ip_str: str, *, allow_private: bool) -> str | None:
    """Why ``ip_str`` may not be tested (blocked by the SSRF policy), or None if it may."""
    addr = ipaddress.ip_address(plain_address(ip_str))
    never = (
        ("loopback", addr.is_loopback),
        ("link-local", addr.is_link_local),
        ("multicast", addr.is_multicast),
        ("unspecified", addr.is_unspecified),
    )
    for kind, hit in never:
        if hit:
            return f"a {kind} address is {_NEVER}"
    if not allow_private and (addr.is_private or addr.is_reserved):
        return f"a private or reserved address is {_PRIVATE}"
    return None


def _is_blocked_ip(ip_str: str, *, allow_private: bool) -> bool:
    return _refusal(ip_str, allow_private=allow_private) is not None


def validate_target_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: set[str] | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    allow_userinfo: bool = False,
) -> str:
    """Return `url` rebuilt, if it is a safe HTTP(S) target that does not resolve to blocked IPs.

    Only the returned value may be connected to or handed to a scanner.
    """
    verified = canonical_url(url, allow_userinfo=allow_userinfo)
    parsed = urlsplit(verified)
    hostname = parsed.hostname or ""

    if hostname in _BLOCKED_HOSTNAMES and not allow_private:
        raise TargetGuardError(f"Blocked internal hostname {hostname}: {_PRIVATE}")

    if allowed_hosts is not None and hostname not in {h.lower() for h in allowed_hosts}:
        raise TargetGuardError(f"Target host {hostname!r} is not in the registered allowlist")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Check literal IP first so we don't rely solely on DNS.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if why := _refusal(hostname, allow_private=allow_private):
            raise TargetGuardError(f"Target address {hostname} is blocked: {why}")
        return verified

    _check_resolved(hostname, port, allow_private, resolver or socket.getaddrinfo)
    return verified


def _check_resolved(hostname: str, port: int, allow_private: bool, resolve: Callable[..., list[Any]]) -> None:
    try:
        infos = resolve(hostname, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise TargetGuardError(f"Failed to resolve target host {hostname!r}: {exc}") from exc

    if not infos:
        raise TargetGuardError(f"No DNS records resolved for target host {hostname!r}")

    for info in infos:
        resolved_ip = info[4][0]
        if why := _refusal(resolved_ip, allow_private=allow_private):
            raise TargetGuardError(
                f"Target host {hostname!r} resolved to blocked address {resolved_ip}: {why}"
            )


def _same_address(registered_url: str, target_url: str | None) -> str:
    """The address to scan: the registered one, or a path on its scheme, host and port."""
    try:
        registered = canonical_url(registered_url)
    except TargetGuardError as exc:
        raise TargetGuardError(f"The registered address cannot be used, set it again: {exc}") from exc
    candidate = canonical_url(target_url) if target_url else registered
    host, wanted = urlsplit(candidate).hostname, urlsplit(registered).hostname
    if host != wanted:
        raise TargetGuardError(f"Target host {host!r} does not match registered host {wanted!r}")
    if origin_of(candidate) != origin_of(registered):
        raise TargetGuardError(
            "A scan uses the registered scheme and port; a request may only choose the path"
        )
    return candidate


async def verify_registered_dast_target(
    db: Any,
    repo_id: str,
    target_url: str | None = None,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Ensure `repo_id` is registered and `target_url` matches its allowlisted host.

    Only the repository's ``allow_private_dast`` opens private addresses: a flag
    sent with a scan request would let whoever starts the scan decide that.
    """
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise TargetGuardError(f"Repository {repo_id!r} is not registered")

    # Never the clone URL: without a live target there is nothing that may be scanned.
    registered_url = repo.get("target_url") or repo.get("dast_url")
    if not registered_url:
        raise TargetGuardError(
            "No live application address is set for this repository. "
            f"Set one with PUT /api/repositories/{repo_id}/dast-target."
        )

    candidate = _same_address(str(registered_url), target_url)
    verified = validate_target_url(
        candidate, allow_private=bool(repo.get("allow_private_dast")), resolver=resolver
    )
    return repo, verified
