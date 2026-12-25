"""Operation shapes from the input names a route handler's source reads. Every value is a string."""

from __future__ import annotations

import logging
import re

from engines.api_testing.builder import names
from engines.api_testing.builder.model import BodyShape, OperationShape, ParamShape, Source
from engines.api_testing.builder.openapi_body import FORM, JSON
from engines.api_testing.request_seeds import MAX_SEEDS, inputs_of

logger = logging.getLogger(__name__)
_PLACEHOLDER = re.compile(r"\{([^}]+)\}")
_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _params(template: str, query: list[str]) -> list[ParamShape]:
    path = [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in _PLACEHOLDER.findall(template)
    ]
    return path + [ParamShape(name=n, location="query", required=True) for n in query]


def _bodies(method: str, fields: list[str]) -> list[BodyShape]:
    if method == "DELETE" or not fields:
        return []
    required = [] if method == "PATCH" else [
        n for n in fields if not (names.is_privilege(n) or names.is_owner(n) or names.is_method_override(n))
    ]  # fmt: skip
    schema = {"type": "object", "properties": {n: {"type": "string"} for n in fields}, "required": required}
    # The source does not say how the body is encoded; a form is tried when JSON is refused.
    return [BodyShape(content_type=kind, schema_=schema) for kind in (JSON, FORM)]


def seed_shapes(repo_path: str) -> list[OperationShape]:
    """Best effort, like the request seeds: a repository that cannot be read gives none, and a warning."""
    try:
        return _shapes(repo_path)
    except Exception:  # noqa: BLE001
        logger.warning("no request shapes from the repository's source", exc_info=True)
        return []


def _shapes(repo_path: str) -> list[OperationShape]:
    from engines.api_testing.policy.extract import handler_locator
    from engines.api_testing.routes import extract_routes

    locator = handler_locator(repo_path)
    found: dict[tuple[str, str], OperationShape] = {}
    for route in extract_routes(repo_path):
        methods = ("POST",) if route.method == "ANY" else (route.method,)
        handler = locator.handler(route) if set(methods) & set(_METHODS) else None
        if handler is None:
            continue
        query, body = inputs_of("\n".join(span.text for span in handler.spans))
        for method in (m for m in methods if m in _METHODS and (query or body)):
            bodies = _bodies(method, body)
            found.setdefault((method, route.template), OperationShape(
                method=method, template=route.template, params=_params(route.template, query),
                body=bodies[0] if bodies else None, other_bodies=bodies[1:], source=Source.SEED,
            ))  # fmt: skip
        if len(found) >= MAX_SEEDS:
            break
    return list(found.values())[:MAX_SEEDS]
