"""One reading of a live-target address, rebuilt before anything connects to it (ADR-021).

The guard reads an address with ``urllib.parse``; external scanners read it
with other parsers. urllib3 ends the host at a backslash, so
``http://elsewhere\\@registered/`` passed every host check and then connected to
``elsewhere``. Addresses that parsers can disagree about are refused, and
callers get the address rebuilt from the parts that were checked.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import SplitResult, urlsplit, urlunsplit

import idna


class TargetGuardError(ValueError):
    """Raised when a target URL or asset fails SSRF or ownership checks."""


_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOSTNAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")


def plain_address(address: str) -> str:
    """The IPv4 address an IPv6 wrapper (mapped or NAT64) stands for, else the address as it is."""
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv4Address):
        return str(parsed)
    if parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    if parsed in _NAT64:
        return str(ipaddress.IPv4Address(parsed.packed[-4:]))
    return str(parsed)


def _split(url: str, allow_userinfo: bool) -> tuple[SplitResult, int | None]:
    if not url or not isinstance(url, str) or not url.strip():
        raise TargetGuardError("Target URL must be a non-empty string")
    text = url.strip()
    if "\\" in text or any(c.isspace() or not c.isprintable() for c in text):
        raise TargetGuardError("Target URL must not contain backslashes, spaces or control characters")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise TargetGuardError(f"Target URL cannot be read: {exc}") from exc
    if parts.scheme.lower() not in _DEFAULT_PORTS:
        raise TargetGuardError(f"Unsupported URL scheme: {parts.scheme!r}")
    userinfo, at, host = parts.netloc.rpartition("@")
    # Two '@' signs are read differently by different clients, whatever the address is used for.
    if (at and (not allow_userinfo or "@" in userinfo)) or "%" in host:
        raise TargetGuardError("The host part of a target URL must not contain '@' or '%'")
    return parts, port


def _canonical_host(raw: str | None) -> str:
    host = (raw or "").lower()
    if ":" in host:  # urlsplit strips the brackets of an IPv6 literal
        try:
            address = ipaddress.IPv6Address(host)
            # A mapped address connects to the IPv4 server, so it must be read as that server.
            return str(address.ipv4_mapped or address)
        except ValueError as exc:
            raise TargetGuardError(f"Not an IPv6 address: {host}") from exc
    if not host.isascii():
        try:
            host = idna.encode(host, uts46=True).decode()
        except idna.IDNAError as exc:
            raise TargetGuardError(f"Target host name cannot be read: {exc}") from exc
    host = host.rstrip(".")
    if not host:
        raise TargetGuardError("Target URL is missing a hostname")
    if not _HOSTNAME.fullmatch(host):
        raise TargetGuardError(f"Target host name {host!r} has characters a host name cannot have")
    return host


def canonical_url(url: str, *, allow_userinfo: bool = False) -> str:
    """``url`` as every client reads it: lower-case host, no fragment, no trailing dot.

    A user name is refused for scan targets; webhooks and exporters may carry one.
    """
    parts, port = _split(url, allow_userinfo)
    host = _canonical_host(parts.hostname)
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    userinfo, at, _ = parts.netloc.rpartition("@")
    netloc = f"{userinfo}{at}{netloc}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))


def host_of(url: str | None) -> str:
    """The host name of ``url``, or ``""`` when it has none that can be trusted."""
    try:
        return urlsplit(canonical_url(str(url or ""))).hostname or ""
    except TargetGuardError:
        return ""


def claimed_hosts(url: str) -> set[str]:
    """Every host an address could be read as, refused or not.

    Only for finding production servers: a label stored before the address
    rules must still protect its server.
    """
    if host := host_of(url):
        return {host}
    found = set()
    for reading in (url, url.replace("\\", "/")):
        try:
            found.add(_canonical_host(urlsplit(reading).hostname))
        except ValueError:  # this reading names no host; the other one may
            continue
    return found


def origin_of(url: str | None) -> tuple[str, str, int] | None:
    """Scheme, host and port that ``url`` connects to; ``None`` when it cannot be read."""
    try:
        parts = urlsplit(canonical_url(str(url or "")))
    except TargetGuardError:
        return None
    return parts.scheme, parts.hostname or "", parts.port or _DEFAULT_PORTS[parts.scheme]
