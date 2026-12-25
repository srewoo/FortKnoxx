"""File paths and links as the URI references SARIF requires.

A path with a space, ``#`` or ``%`` is not a URI, and one invalid value makes a
code host reject the whole file.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit, urlunsplit

_STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_HOST_SAFE = ":[]@%!$&'()*+,;=-._~"
_PART_SAFE = "/:@!$&'()*+,;=%?-._~"


def _part(text: str, safe: str = _PART_SAFE) -> str:
    return _STRAY_PERCENT.sub("%25", quote(text, safe=safe, errors="replace"))


def web_link(value: object) -> str | None:
    """``value`` as an http(s) URI, or None if it is not a link."""
    if not isinstance(value, str) or not value.lower().startswith(("http://", "https://")):
        return None
    try:
        parts = urlsplit(value.strip())
        _ = parts.port  # raises for a port that is not a number
    except ValueError:
        return None
    if not parts.netloc or parts.netloc.count("@") > 1:
        return None
    return urlunsplit(
        (
            parts.scheme,
            _part(parts.netloc, _HOST_SAFE),
            _part(parts.path),
            _part(parts.query),
            _part(parts.fragment),
        )
    )


def artifact_uri(path: object) -> str | None:
    """A repository path (or scanned URL) as a URI reference; None when there is no place."""
    text = str(path or "").strip()
    if not text or text == "unknown":
        return None
    if link := web_link(text):
        return link
    # Relative to the repository root, so no leading slash and no scheme-like "c:".
    return quote(text.replace("\\", "/").lstrip("/"), safe="/", errors="replace") or None
