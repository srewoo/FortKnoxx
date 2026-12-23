"""Find and read the OpenAPI / Swagger documents of a repository, wherever they are kept."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

logger = logging.getLogger(__name__)

_METHODS = frozenset({"get", "post", "put", "patch", "delete"})
_SKIP = frozenset({".git", "node_modules", "vendor", "venv", ".venv", "site-packages", "dist", "build", "target",
                   "test", "tests", "__tests__", "testdata", "fixtures", "__pycache__"})  # fmt: skip
_MAX_BYTES, _MAX_SPECS, _HEAD = 10_000_000, 50, 4096
# The version key stands near the top; checking it first avoids parsing every YAML file.
_VERSION = re.compile(r"""^\s*\{?\s*["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]\.""", re.MULTILINE)
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _candidates(root: Path) -> Iterator[Path]:
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP)
        for name in sorted(names):
            path = Path(base, name)
            if name.endswith((".yaml", ".yml", ".json")) and not path.is_symlink():
                yield path


def _read(path: Path) -> dict[str, Any] | None:
    try:
        if path.stat().st_size > _MAX_BYTES:
            return None
        with path.open(encoding="utf-8", errors="replace") as handle:
            head = handle.read(_HEAD)
            if not _VERSION.search(head):
                return None
            doc = yaml.load(head + handle.read(), Loader=_LOADER)  # noqa: S506 - a safe loader; reads JSON too
    except (OSError, yaml.YAMLError, RecursionError, ValueError) as exc:
        logger.warning("Could not read the API description %s: %s", path.name, type(exc).__name__)
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) else None


def find_specs(repo_path: str) -> list[dict[str, Any]]:
    """Every API description in the checkout, outside of tests and dependencies."""
    found = []
    for path in _candidates(Path(repo_path)):
        if doc := _read(path):
            found.append(doc)
            if len(found) == _MAX_SPECS:
                logger.warning("Only the first %d API descriptions are used", _MAX_SPECS)
                break
    return found


def _base_path(doc: dict[str, Any]) -> str:
    """Swagger 2 has ``basePath``; OpenAPI 3 puts the prefix into the server's URL."""
    if doc.get("basePath"):
        return str(doc["basePath"]).rstrip("/")
    servers = doc.get("servers")
    first = servers[0] if isinstance(servers, list) and servers else None
    url = str(first.get("url") or "") if isinstance(first, dict) else ""
    if "{" in url:  # a template such as https://{tenant}.example.com/{version}
        return ""
    return urlsplit(url).path.rstrip("/")


def spec_operations(doc: dict[str, Any]) -> list[tuple[str, str]]:
    """``(METHOD, template)`` for every operation of an OpenAPI 3 / Swagger 2 document."""
    base = _base_path(doc)
    ops = []
    for path, item in (doc.get("paths") or {}).items():
        for method in item if isinstance(item, dict) else ():
            if str(method).lower() in _METHODS:
                ops.append((str(method).upper(), f"{base}{path}"))
    return ops


def repository_operations(repo_path: str) -> list[tuple[str, str]]:
    return sorted({op for doc in find_specs(repo_path) for op in spec_operations(doc)})
