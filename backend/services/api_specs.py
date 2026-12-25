"""Find and read the OpenAPI / Swagger documents of a repository, wherever they are kept."""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from engines.api_testing.safe_get import WIPES_STATE_URL
from utils.bounded_yaml import BoundedCSafeLoader

logger = logging.getLogger(__name__)

_METHODS = frozenset({"get", "post", "put", "patch", "delete"})
_SKIP = frozenset({".git", "node_modules", "vendor", "venv", ".venv", "site-packages", "dist", "build", "target",
                   "test", "tests", "__tests__", "testdata", "fixtures", "__pycache__"})  # fmt: skip
_MAX_BYTES, _MAX_SPECS, _HEAD = 10_000_000, 50, 4096
# The version key stands near the top; checking it first avoids parsing every YAML file.
_VERSION = re.compile(r"""^\s*\{?\s*["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]\.""", re.MULTILINE)
_LOADER = BoundedCSafeLoader
_WIPES = re.compile(WIPES_STATE_URL)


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
    except Exception as exc:  # noqa: BLE001 - the loader raises many kinds on text it did not expect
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


def spec_file(repo_path: str | None) -> str | None:
    """Path of the first API description in the checkout, for a tool that reads the file itself."""
    if not repo_path:
        return None
    return next((str(p) for p in _candidates(Path(repo_path)) if _read(p)), None)


def retargeted(path: str, target_url: str) -> str | None:
    """The description as JSON, with its server replaced by ``target_url`` (its path prefix is kept).

    A description in a repository names production or localhost; the scan must go to the target.
    """
    return _retarget(_read(Path(path)), target_url)


def retarget_text(text: str, target_url: str) -> str | None:
    """As ``retargeted``, for a description already in memory (fetched from the application)."""
    try:
        doc = yaml.load(text, Loader=_LOADER) if _VERSION.search(text[:_HEAD]) else None  # noqa: S506 - safe loader
    except Exception as exc:  # noqa: BLE001 - as in _read
        logger.warning("Could not read the fetched API description: %s", type(exc).__name__)
        return None
    return _retarget(
        doc if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) else None, target_url
    )


_MAX_NODES = 400_000


def _fits(node: Any, budget: list[int]) -> bool:
    """Walks the document as it will be written out. YAML aliases make a few hundred bytes expand without end."""
    budget[0] -= 1
    if budget[0] < 0:
        return False
    children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    return all(_fits(child, budget) for child in children)


def _one_target(paths: dict[str, Any]) -> dict[str, Any]:
    """Without addresses that wipe the application by name, and without servers of their own."""
    kept: dict[str, Any] = {}
    for path, item in paths.items():
        if _WIPES.match(str(path)):
            continue
        if isinstance(item, dict):
            item = {
                k: ({a: b for a, b in v.items() if a != "servers"} if isinstance(v, dict) else v)
                for k, v in item.items()
                if k != "servers"
            }
        kept[path] = item
    return kept


def _retarget(doc: dict[str, Any] | None, target_url: str) -> str | None:
    if doc is None or not _fits(doc, [_MAX_NODES]):
        return None
    doc = {**doc, "paths": _one_target(doc["paths"])}
    target, base = urlsplit(target_url), _base_path(doc)
    if "swagger" in doc:
        doc = {**doc, "host": target.netloc, "schemes": [target.scheme], "basePath": base or "/"}
    else:
        doc = {**doc, "servers": [{"url": f"{target.scheme}://{target.netloc}{base}"}]}
    return json.dumps(doc, default=str)


def repository_operations(repo_path: str) -> list[tuple[str, str]]:
    return sorted({op for doc in find_specs(repo_path) for op in spec_operations(doc)})
