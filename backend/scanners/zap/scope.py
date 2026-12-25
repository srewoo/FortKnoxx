"""Regexes for ZAP's scope, built from the registered address.

ZAP takes scope as regular expressions over the whole URL. Built by pasting the
address in unescaped with ``.*`` after it, ``https://app.example.com`` also
matched ``https://app.example.com.evil.net``. Every pattern here is escaped and
ends at a boundary.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlparse, urlsplit, urlunsplit

import idna

_DEFAULT_PORTS = {"http": 80, "https": 443}
_BOUNDARY = r"(?:[/?#].*)?$"
# Characters a path may carry as they are; "%" keeps what is already encoded.
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"


def encoded_url(url: str) -> str:
    """The address as it goes on the wire, which is what ZAP matches: punycode host, percent-encoded path.

    Raises ``ValueError`` when the host has no such form: guessing one could attack another domain.
    """
    parts = urlsplit(url)
    netloc, host = parts.netloc, parts.hostname
    if host and not host.isascii():
        userinfo, at, _ = netloc.rpartition("@")
        port = f":{parts.port}" if parts.port is not None else ""
        try:
            netloc = f"{userinfo}{at}{idna.encode(host, uts46=True).decode()}{port}"
        except idna.IDNAError:
            raise ValueError("the ZAP target's host name cannot be encoded for the network") from None
    return urlunsplit(parts._replace(netloc=netloc, path=quote(parts.path, safe=_PATH_SAFE)))


def _origin(url: str) -> str:
    parts = urlparse(encoded_url(url))
    scheme, host = parts.scheme.lower(), parts.hostname
    if scheme not in _DEFAULT_PORTS or not host:
        raise ValueError("the ZAP target must be an http or https address with a host")
    host = f"[{host}]" if ":" in host else host
    default = _DEFAULT_PORTS[scheme]
    port = f"(?::{default})?" if parts.port in (None, default) else f":{parts.port}"
    return f"(?i:{re.escape(scheme)}://{re.escape(host)}){port}"


def origin_pattern(url: str) -> str:
    """Every address on the target's scheme, host and port, and no other."""
    return f"^{_origin(url)}{_BOUNDARY}"


def target_pattern(url: str) -> str:
    """The registered path and what is under it: ``/api`` does not take in ``/api-internal``."""
    return f"^{_origin(url)}{re.escape(urlparse(encoded_url(url)).path.rstrip('/'))}{_BOUNDARY}"


def outside_pattern(includes: list[str]) -> str:
    """Matches what no include matches.

    WHY: ZAP also puts everything that merely starts with a context URL in scope, so the includes
    alone do not keep it out; an exclusion does, because exclusions win.
    """
    return f"^(?!(?:{'|'.join(includes)})$).*$"
