"""Locate candidate strings in a response body with JSONPath-style paths."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MAX_DEPTH = 20
_MAX_NODES = 50_000
_BINARY = ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/zip",
           "application/pdf", "application/gzip")


def is_binary(content_type: str) -> bool:
    return content_type.lower().startswith(_BINARY)


def _child(path: str, key: str) -> str:
    return f"{path}.{key}" if _IDENT.match(key) else f"{path}['{key}']"


def walk_json(doc: object) -> Iterator[tuple[str, str | None, object]]:
    """Yield ``(jsonpath, key, value)`` for every scalar string leaf.

    ``key`` is the nearest object key (None for bare array items). Bounded
    by depth and node count so a hostile body cannot stall a scan.
    """
    stack: list[tuple[str, str | None, object, int]] = [("$", None, doc, 0)]
    seen = 0
    while stack and seen < _MAX_NODES:
        path, key, node, depth = stack.pop()
        seen += 1
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, dict):
            stack.extend((_child(path, str(k)), str(k), val, depth + 1) for k, val in reversed(list(node.items())))
        elif isinstance(node, list):
            stack.extend((f"{path}[{i}]", key, val, depth + 1) for i, val in reversed(list(enumerate(node))))
        elif isinstance(node, str):
            yield path, key, node


def candidates(body: bytes, content_type: str) -> Iterator[tuple[str, str | None, str]]:
    """Yield ``(location, key, text)`` units to scan from a body."""
    text = body.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if "json" in content_type.lower() or stripped[:1] in ("{", "["):
        try:
            yield from walk_json(json.loads(text))
            return
        except ValueError:
            pass  # not JSON after all: fall back to line scan
    for n, line in enumerate(text.splitlines(), start=1):
        if line.strip():
            yield f"body.line[{n}]", None, line


def normalise_location(location: str) -> str:
    """Collapse array indices so ``$.u[3].ssn`` and ``$.u[4].ssn`` dedupe."""
    return re.sub(r"\[\d+\]", "[*]", location)
