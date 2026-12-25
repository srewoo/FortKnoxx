"""Which targets and routes may be sent a valid request.

A valid request does things. Both rules hold inside the builder, whatever the
caller checked before.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from typing import Any

from engines.api_testing.builder.model import OperationShape
from engines.api_testing.safe_get import ACCOUNT_FIELD, HAS_SIDE_EFFECT, is_safe_to_open

_NOT_PRODUCTION = frozenset({"development", "staging"})


def refuses_target(environment: str | None) -> bool:
    """True unless the repository says the target is not production."""
    return str(environment or "").lower() not in _NOT_PRODUCTION


def _field_names(schema: Any, depth: int = 0) -> Iterator[str]:
    if not isinstance(schema, dict) or depth > 8:
        return
    for name, sub in schema.get("properties", {}).items():
        yield name
        yield from _field_names(sub, depth + 1)
    yield from _field_names(schema.get("items"), depth + 1)


def _words(shapes: Iterable[OperationShape]) -> Iterator[str]:
    for shape in shapes:
        yield from (p.name for p in shape.params if p.location == "query")
        for body in [shape.body, *shape.other_bodies]:
            if body:
                yield from _field_names(body.schema_)


def has_side_effect(template: str, shapes: Sequence[OperationShape]) -> bool:
    """Going by the names, a request would pay, write to someone, end a session or change an account."""
    if not is_safe_to_open(template):
        return True
    return any(
        HAS_SIDE_EFFECT.search(word) or ACCOUNT_FIELD.search(word) for word in (template, *_words(shapes))
    )
