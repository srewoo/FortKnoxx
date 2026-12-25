"""One made-up scalar that a validator accepts, and the check of any value against its schema."""

from __future__ import annotations

import base64
import datetime
import math
import secrets
import uuid
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry

from engines.api_testing.builder.names import words

MAX_STRING = 1000
_SMALLEST_STEP = 1e-9
NOTHING: Any = object()  # there is no value: None is a value
_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)
_NAMED = {"email": "email", "mail": "email", "url": "uri", "uri": "uri", "website": "uri", "phone": "phone",
          "mobile": "phone", "password": "password", "passwd": "password", "pwd": "password"}  # fmt: skip


@dataclass(frozen=True)
class FileValue:
    """A file to upload; only the encoder knows how it goes on the wire."""

    filename: str
    content_type: str
    data: bytes


def satisfies(value: Any, schema: dict[str, Any]) -> bool:
    """Formats and patterns are not checked: ``pattern`` was removed and is never run."""
    # An empty registry: by default jsonschema would fetch a remote ``$ref``.
    return Draft202012Validator(schema, registry=Registry()).is_valid(value)


def hinted_format(name: str, schema: dict[str, Any]) -> str | None:
    """The declared format, or else what the field's name says it holds."""
    if declared := schema.get("format"):
        return declared
    return next((_NAMED[w] for w in words(name) if w in _NAMED), None)


def _formatted(kind: str) -> Any:
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    fixed = {
        "uri": "https://example.test/fkx",
        "url": "https://example.test/fkx",
        "iri": "https://example.test/fkx",
        "uri-reference": "https://example.test/fkx",
        "date": now.date().isoformat(),
        "date-time": now.isoformat(),
        "time": now.timetz().isoformat(),
        "ipv4": "192.0.2.1",
        "ipv6": "2001:db8::1",
        "hostname": "example.test",
        "phone": "+15550100000",
        "byte": base64.b64encode(b"fortknoxx").decode(),
    }
    if kind == "email":  # not ``.test``: email-validator, behind pydantic's EmailStr, refuses it
        return f"fkx-{secrets.token_hex(4)}@example.com"
    if kind == "uuid":
        return str(uuid.uuid4())
    if kind == "password":
        return f"Fx7!{secrets.token_urlsafe(9)}"
    if kind == "binary":
        return FileValue("fkx.png", "image/png", _PNG)
    return fixed.get(kind, NOTHING)


def fitted(text: str, schema: dict[str, Any]) -> Any:
    low, high = schema.get("minLength", 0), schema.get("maxLength", MAX_STRING)
    if low > min(high, MAX_STRING):
        return NOTHING
    return text[: min(high, MAX_STRING)].ljust(low, "a")


def _number(schema: dict[str, Any], whole: bool) -> Any:
    """1 if it fits, or else the nearest thing to the bounds that does."""
    low = schema.get("minimum", schema.get("exclusiveMinimum"))
    high = schema.get("maximum", schema.get("exclusiveMaximum"))
    step = schema.get("multipleOf")
    near = [1]
    if low is not None:
        near += [low, low + 1, (low + high) / 2 if high is not None else low + 0.5]
    if high is not None:
        near += [high, high - 1]
    if step and step >= _SMALLEST_STEP:  # dividing by less overflows
        near += [step, math.ceil((low or 0) / step) * step, math.floor((high or 0) / step) * step]
    for value in near:
        value = math.ceil(value) if whole else value
        if satisfies(value, schema):
            return value
    return NOTHING


def synthesise(schema: dict[str, Any], name: str) -> Any:
    """A value for a scalar schema of one type, or ``NOTHING`` when none can be met."""
    kind = schema.get("type", "string")
    if kind in ("integer", "number"):
        return _number(schema, kind == "integer")
    if kind == "boolean":
        return False
    if kind == "null":
        return None
    named = hinted_format(name, schema)
    value = _formatted(named) if named else NOTHING
    if value is NOTHING:
        value = fitted(f"fkx-{secrets.token_hex(4)}", schema)
    elif named == "password":
        value = fitted(value, schema)
    if value is NOTHING or isinstance(value, FileValue) or satisfies(value, schema):
        return value
    return NOTHING
