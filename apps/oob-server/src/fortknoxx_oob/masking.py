"""Header selection and secret masking for recorded interactions."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

MASKED = "***"
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key"})
RECORDED_HEADERS = frozenset(
    {
        "host",
        "user-agent",
        "content-type",
        "content-length",
        "accept",
        "referer",
        "origin",
        "x-forwarded-for",
        "x-real-ip",
    }
) | SENSITIVE_HEADERS


def select_headers(headers: Iterable[tuple[str, str]] | Mapping[str, str]) -> dict[str, str]:
    """Keep only allowlisted headers; mask the value of credential-bearing ones."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict[str, str] = {}
    for name, value in items:
        key = name.lower()
        if key not in RECORDED_HEADERS:
            continue
        out[key] = MASKED if key in SENSITIVE_HEADERS else value[:512]
    return out
