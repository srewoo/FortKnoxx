"""Requests worth handing to an attack tool, built from what the code reads.

A crawler does not find ``GET /search?q=`` on a single-page app, or the body
of a login call. The handler's source names them: ``req.query.q``,
``request.args.get("q")``, ``req.body.email``. Each route whose handler reads
such inputs becomes one harmless request carrying them, so the tool's own
injection rules have parameters to work on.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlencode

from engines.api_testing.safe_get import is_safe_to_open

logger = logging.getLogger(__name__)
MAX_SEEDS = 200
_NAME = r"""['"]([A-Za-z_][\w-]{0,40})['"]"""
_QUERY = re.compile(
    r"\breq(?:uest)?\.query\.([A-Za-z_]\w{0,40})|\breq(?:uest)?\.query\[" + _NAME + r"\]"
    r"|\brequest\.(?:args|GET|query_params)(?:\.get(?:list)?\(|\[)\s*" + _NAME
)
_BODY = re.compile(
    r"\breq(?:uest)?\.body\.([A-Za-z_]\w{0,40})|\breq(?:uest)?\.body\[" + _NAME + r"\]"
    r"|\brequest\.(?:json|form|POST|data|get_json\(\))(?:\.get\(|\[)\s*" + _NAME
)
_PARAM = re.compile(r"\{[^}]+\}")
_WRITES = ("POST", "PUT", "PATCH")


def _names(pattern: re.Pattern[str], text: str) -> list[str]:
    found = (next(g for g in m.groups() if g) for m in pattern.finditer(text))
    return list(dict.fromkeys(found))[:12]


def inputs_of(text: str) -> tuple[list[str], list[str]]:
    """``(query names, body names)`` a handler's source reads."""
    return _names(_QUERY, text), _names(_BODY, text)


def _seed(base: str, method: str, template: str, query: list[str], body: list[str]) -> dict[str, Any] | None:
    url = base + _PARAM.sub("1", template)
    if method == "GET" and query:
        return {"url": f"{url}?{urlencode(dict.fromkeys(query, '1'))}", "method": "GET"}
    if method in _WRITES and body:
        return {
            "url": url,
            "method": method,
            "headers": ["Content-Type:application/json"],
            "data": json.dumps(dict.fromkeys(body, "1")),
        }
    return None


def request_seeds(target_url: str, repo_path: str | None, *, writes: bool) -> list[dict[str, Any]]:
    """One request per route whose handler reads named inputs. ``writes``: include requests that send a body.

    Best effort: a repository that cannot be read yields no seeds, never an error.
    """
    if not repo_path:
        return []
    try:
        from engines.api_testing.policy.extract import _Locator
        from engines.api_testing.routes import extract_routes
        from engines.api_testing.routes.files import RepoFiles

        locator, routes = _Locator(RepoFiles(repo_path)), extract_routes(repo_path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("no request seeds from the repository: %s", exc)
        return []
    base, seeds = target_url.rstrip("/"), {}
    for route in routes:
        methods = ("GET", "POST") if route.method == "ANY" else (route.method,)
        handler = locator.handler(route) if is_safe_to_open(route.template) else None
        if handler is None:
            continue
        query, body = inputs_of("\n".join(span.text for span in handler.spans))
        for method in methods:
            seed = _seed(base, method, route.template, query, body) if writes or method == "GET" else None
            if seed:
                seeds.setdefault((method, route.template), seed)
        if len(seeds) >= MAX_SEEDS:
            break
    return list(seeds.values())[:MAX_SEEDS]
