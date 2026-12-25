"""The request body of one operation: OpenAPI 3 ``requestBody``, Swagger 2 ``body`` and ``formData``."""

from __future__ import annotations

import re
from typing import Any

from engines.api_testing.builder.model import BodyShape
from engines.api_testing.builder.normalise import Expander

JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data"
# The type goes into a request header: nothing but a plain type/subtype gets through.
MEDIA_TYPE = re.compile(r"[a-z0-9.+-]+/[a-z0-9.+-]+")
_NO_BODY = frozenset({"GET", "DELETE"})  # a body on these has no defined meaning (OpenAPI 3.1.1)
Bodies = tuple[list[BodyShape], list[str]]  # what can be written, and the types that cannot


def media_type(raw: Any) -> tuple[str, int] | None:
    """The type to send and its rank (JSON first), or None for one the builder cannot write."""
    name = str(raw).split(";")[0].strip().lower()
    name = JSON if name == "*/*" else name
    if not MEDIA_TYPE.fullmatch(name) or name == "application/json-patch+json":
        return None
    if name == JSON or name.endswith("+json"):
        return name, 0
    return (name, {FORM: 1, MULTIPART: 2}[name]) if name in (FORM, MULTIPART) else None


def examples_of(expander: Expander, node: dict[str, Any]) -> list[Any]:
    """``example`` and the inline values of ``examples``, as JSON."""
    named = node.get("examples")
    found = [node["example"]] if "example" in node else []
    for entry in named.values() if isinstance(named, dict) else ():
        resolved = expander.resolve(entry)
        if "value" in resolved:  # externalValue is never fetched
            found.append(resolved["value"])
    return expander.schema({"examples": found}).get("examples", []) if found else []


def body_shapes(
    expander: Expander, method: str, operation: dict[str, Any], params: list[dict[str, Any]]
) -> Bodies:
    swagger = "swagger" in expander.doc
    declared = [p for p in params if p.get("in") in ("body", "formData")] if swagger else []
    if not declared and not operation.get("requestBody"):
        return [], []
    if method in _NO_BODY:
        expander.note(f"a request body on {method} was ignored")
        return [], []
    if swagger:
        return _swagger(expander, operation, declared)
    return _openapi(expander, expander.resolve(operation.get("requestBody")))


def _openapi(expander: Expander, request_body: dict[str, Any]) -> Bodies:
    content = request_body.get("content")
    ranked, unsupported = [], []
    for raw, media in content.items() if isinstance(content, dict) else ():
        kind = media_type(raw)
        if kind is None:
            unsupported.append(str(raw)[:80])
        else:
            ranked.append((kind[1], _media(expander, kind[0], expander.resolve(media))))
    return [shape for _, shape in sorted(ranked, key=lambda pair: pair[0])], unsupported


def _media(expander: Expander, content_type: str, media: dict[str, Any]) -> BodyShape:
    encoding = media.get("encoding")
    parts = {}
    for name, entry in encoding.items() if isinstance(encoding, dict) else ():
        first = str(expander.resolve(entry).get("contentType", "")).split(",")[0].strip().lower()
        if MEDIA_TYPE.fullmatch(first):
            parts[expander.spend_text(str(name))] = first
    return BodyShape(
        content_type=content_type,
        schema_=expander.schema(media.get("schema", {})),
        encoding=parts,
        examples=examples_of(expander, media),
    )


def _swagger(expander: Expander, operation: dict[str, Any], declared: list[dict[str, Any]]) -> Bodies:
    consumes = operation.get("consumes") or expander.doc.get("consumes")
    consumes = [str(c) for c in consumes] if isinstance(consumes, list) else []
    body = next((p for p in declared if p.get("in") == "body"), None)
    if body is None:
        return [_form(expander, declared, consumes)], []
    kinds = [k for k in map(media_type, consumes or [JSON]) if k and k[1] == 0]
    if not kinds:
        return [], [c[:80] for c in consumes]
    schema = expander.schema(body.get("schema", {}))
    return [BodyShape(content_type=kinds[0][0], schema_=schema, examples=examples_of(expander, body))], []


def _form(expander: Expander, fields: list[dict[str, Any]], consumes: list[str]) -> BodyShape:
    properties, required, files = {}, [], False
    for param in fields:
        name = expander.spend_text(str(param.get("name", "")))
        if param.get("type") == "file":
            properties[name], files = {"type": "string", "format": "binary"}, True
        else:
            properties[name] = expander.schema(param)
        if param.get("required") is True:
            required.append(name)
    content_type = MULTIPART if files or MULTIPART in consumes else FORM
    schema = {"type": "object", "properties": properties, "required": required}
    return BodyShape(content_type=content_type, schema_=schema)
