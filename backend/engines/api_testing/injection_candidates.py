"""Which inputs of the target the injection proofs put values into.

Sources, in order: forms found while crawling, addresses the user listed, what
the code reads (request seeds), stored request shapes, and ``{id}`` routes read
from the application. An address that by its name does something, a body that
could touch an account or an existing record, and anything off the target's own
origin are left out. Bodies are sent only when ``bodies`` allows it.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from engines.api_testing.injection_common import SLOT, Candidate, origin_of
from engines.api_testing.request_seeds import _may_write
from engines.api_testing.safe_get import is_safe_to_open

MAX_CANDIDATES = 150
_PLACEHOLDER = re.compile(r"\{[^}]+\}")


def max_candidates() -> int:
    try:
        return max(1, min(int(os.environ.get("FORTKNOXX_INJECTION_MAX_CANDIDATES", MAX_CANDIDATES)), 1000))
    except ValueError:
        return MAX_CANDIDATES


def _from_url(base: str, address: str) -> list[Candidate]:
    url = address if address.lower().startswith(("http://", "https://")) else urljoin(base + "/", address)
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if origin_of(url) != origin_of(base) or not pairs:
        return []
    if not is_safe_to_open(f"{parts.path}?{parts.query}"):
        return []
    plain = f"{origin_of(url)}{parts.path}"
    return [
        Candidate("GET", parts.path or "/", plain, "query", name, value or "1",
                  tuple(p for j, p in enumerate(pairs) if j != i))
        for i, (name, value) in enumerate(pairs)
    ]  # fmt: skip


def _from_template(base: str, template: str) -> list[Candidate]:
    """The last ``{…}`` of a route read from the application: an id or a name taken from the address."""
    found = list(_PLACEHOLDER.finditer(template))
    if not found or not template.startswith("/") or not is_safe_to_open(template):
        return []
    last = found[-1]
    path = (
        _PLACEHOLDER.sub("1", template[: last.start()]) + SLOT + _PLACEHOLDER.sub("1", template[last.end() :])
    )
    return [Candidate("GET", template, base + path, "path", last.group(0).strip("{}"))]


def _from_seed(base: str, seed: Mapping[str, Any], bodies: bool) -> list[Candidate]:
    method, url = str(seed.get("method", "GET")).upper(), str(seed.get("url", ""))
    if method == "GET":
        return _from_url(base, url)
    try:
        body = json.loads(seed.get("data") or "{}")
    except ValueError:
        return []
    path = urlsplit(url).path
    if not bodies or not isinstance(body, dict) or origin_of(url) != origin_of(base):
        return []
    fields = tuple((str(k), str(v)) for k, v in body.items())
    return [
        Candidate(
            method, path, url.split("?")[0], "body", name, value, tuple(f for f in fields if f[0] != name)
        )
        for name, value in fields
    ]


def _from_shape(base: str, shape: Any, bodies: bool) -> list[Candidate]:
    method, template = str(shape.method).upper(), str(shape.template)
    if "{" in template or not is_safe_to_open(template):
        return []
    if method == "GET":
        names = [p.name for p in shape.params if p.location == "query"]
        return _from_url(base, f"{template}?{'&'.join(f'{n}=1' for n in names)}") if names else []
    schema = (shape.body.schema_ if shape.body and "json" in shape.body.content_type else {}) or {}
    names = [
        n for n, s in (schema.get("properties") or {}).items() if (s or {}).get("type", "string") == "string"
    ]
    if not bodies or method != "POST" or not names or not _may_write(template, names):
        return []
    fields = tuple((n, "1") for n in names)
    return [
        Candidate(
            method, template, base + template, "body", name, "1", tuple(f for f in fields if f[0] != name)
        )
        for name in names
    ]


def candidates_for(
    base_url: str,
    *,
    urls: Iterable[str] = (),
    seeds: Iterable[Mapping[str, Any]] = (),
    shapes: Iterable[Any] = (),
    templates: Iterable[str] = (),
    bodies: bool = False,
) -> list[Candidate]:
    """Each input once, capped. ``bodies``: requests with a body may be sent (never on production)."""
    base = base_url.rstrip("/")
    found: dict[tuple[str, str, str, str], Candidate] = {}
    groups = (
        (c for url in urls for c in _from_url(base, url)),
        (c for seed in seeds for c in _from_seed(base, seed, bodies)),
        (c for shape in shapes for c in _from_shape(base, shape, bodies)),
        (c for template in templates for c in _from_template(base, template)),
    )
    for group in groups:
        for cand in group:
            found.setdefault(cand.key, cand)
    return list(found.values())[: max_candidates()]
