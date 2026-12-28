"""Which field an update changes: something harmless whose new value the owner can see."""

from __future__ import annotations

import secrets
from collections.abc import Collection, Mapping
from typing import Any

from engines.api_testing.builder.model import Change, NotRun, NotRunReason, OperationShape
from engines.api_testing.builder.names import is_protected
from engines.api_testing.builder.normalise import CUT, PATTERN
from engines.api_testing.builder.values import NOTHING, fitted, hinted_format, satisfies
from engines.api_testing.builder.walk import branch

_ROOM_FOR_MARKER = 16


def select_change(
    shape: OperationShape,
    current: Mapping[str, Any] | None,
    skip: Collection[str] = (),
    only: Collection[str] | None = None,
) -> Change | NotRun:
    """``skip``: fields already tried whose change did not persist. ``only``: fields known to persist."""
    body = shape.body.schema_ if shape.body else {}
    ranked: list[tuple[int, int, Change]] = []
    for position, (name, schema) in enumerate(body.get("properties", {}).items()):
        if (
            name in skip
            or (only is not None and name not in only)
            or is_protected(name)
            or CUT in schema
            or schema.get("writeOnly")
        ):
            continue
        if found := _candidate(name, branch(schema), (current or {}).get(name, NOTHING)):
            ranked.append((found[0], position, found[1]))
    if ranked:
        return min(ranked, key=lambda r: r[:2])[2]
    return NotRun(
        method=shape.method,
        template=shape.template,
        reason=NotRunReason.NO_MUTABLE_FIELD,
        source=shape.source,
    )


def _candidate(name: str, schema: dict[str, Any], held: Any) -> tuple[int, Change] | None:
    """A change and how good it is (lower is better).

    Without a marker the read-back is compared by equality, so the value the object
    holds must be known: writing what it already has would look like success.
    """
    kind = schema.get("type", "string")
    if _free(name, schema):
        marker = fitted(f"fkx-{secrets.token_hex(4)}", schema)
        if marker is NOTHING:
            return None
        return int(PATTERN in schema), Change(values={name: marker}, marker=marker)
    if held is NOTHING or held is None:
        return None
    if others := [v for v in schema.get("enum", []) if v != held]:
        return 2, Change(values={name: others[0]})
    if kind in ("integer", "number") and isinstance(held, int | float) and not isinstance(held, bool):
        moved = next((v for v in (held + 1, held - 1) if satisfies(v, schema)), None)
        return (3, Change(values={name: moved})) if moved is not None else None
    if kind == "boolean" and isinstance(held, bool):
        return 4, Change(values={name: not held})
    return None


def _free(name: str, schema: dict[str, Any]) -> bool:
    """A string the server is likely to keep exactly as sent."""
    return (
        schema.get("type", "string") == "string"
        and not {"properties", "items"} & set(schema)  # an object or list that names no type
        and not {"enum", "const"} & set(schema)
        and not hinted_format(name, schema)
        and schema.get("maxLength", _ROOM_FOR_MARKER) >= _ROOM_FOR_MARKER
    )


def marker_names(shape: OperationShape, marker: str) -> tuple[str, ...]:
    """The body fields that would keep ``marker`` exactly as sent, so a create can be told apart."""
    body = shape.body.schema_ if shape.body else {}
    return tuple(
        name
        for name, schema in body.get("properties", {}).items()
        if not is_protected(name)
        and CUT not in schema
        and not schema.get("writeOnly")
        and _free(name, branch(schema))
        and fitted(marker, branch(schema)) is not NOTHING
    )
