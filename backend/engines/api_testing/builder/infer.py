"""A schema for values that were seen: names and types only, none of the values."""

from __future__ import annotations

import re
from typing import Any

from engines.api_testing.ingest.model import FILE, MASK

_MAX_DEPTH = 6
_MAX_PROPERTIES = 100
_MAX_ITEMS = 50
_NAME = re.compile(r"[A-Za-z_][\w.\[\]-]{0,64}")
# A key that is an identifier of something (a map keyed by user, order or token), not a field name.
_DATA_NAME = re.compile(r"[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|.*\d{6,}.*")
_INTEGER = re.compile(r"-?(?:0|[1-9]\d{0,15})")
_NUMBER = re.compile(r"-?(?:0|[1-9]\d{0,15})\.\d{1,15}")


def is_field_name(name: Any) -> bool:
    return isinstance(name, str) and bool(_NAME.fullmatch(name)) and not _DATA_NAME.fullmatch(name)


def _kind(value: Any, from_text: bool) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if from_text and value in ("true", "false"):
        return "boolean"
    if from_text and _INTEGER.fullmatch(value):
        return "integer"
    return "number" if from_text and _NUMBER.fullmatch(value) else "string"


def schema_of(values: list[Any], *, from_text: bool = False, depth: int = 0) -> dict[str, Any]:
    """``values``: what one field held across samples. ``from_text``: a form or query, all strings."""
    seen = [v for v in values if v is not None and v != MASK]
    if not seen:
        return {"type": "string"} if MASK in values else {}
    if FILE in seen:
        return {"type": "string", "format": "binary"}
    kinds = {_kind(v, from_text) for v in seen}
    if kinds == {"object"}:
        return object_schema(seen, from_text=from_text, depth=depth)
    if kinds == {"array"}:
        items = [item for value in seen for item in value][:_MAX_ITEMS]
        return {"type": "array", "items": schema_of(items, from_text=from_text, depth=depth + 1)}
    if kinds == {"integer", "number"}:
        return {"type": "number"}
    return {"type": kinds.pop() if len(kinds) == 1 else "string"}


def object_schema(
    samples: list[dict[str, Any]], *, from_text: bool = False, depth: int = 0
) -> dict[str, Any]:
    """Required: what every sample had; with one sample that is all of it."""
    if depth >= _MAX_DEPTH:
        return {"type": "object"}
    names = [n for n in dict.fromkeys(k for s in samples for k in s) if is_field_name(n)][:_MAX_PROPERTIES]
    properties = {
        n: schema_of([s[n] for s in samples if n in s], from_text=from_text, depth=depth + 1) for n in names
    }
    required = [n for n in names if all(n in s for s in samples)]
    return {"type": "object", "properties": properties, "required": required}
