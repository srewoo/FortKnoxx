"""Operation shapes from imported traffic (HAR, Postman, proxy): accepted writes only, no values."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from engines.api_testing.builder.infer import is_field_name, object_schema, schema_of
from engines.api_testing.builder.model import BodyShape, OperationShape, ParamShape, Source
from engines.api_testing.ingest.model import MULTIPART, URLENCODED, ImportedExchange

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_MAX_SAMPLES = 50
_PLACEHOLDER = re.compile(r"\{([^}]+)\}")


def traffic_shapes(exchanges: Iterable[ImportedExchange]) -> list[OperationShape]:
    grouped: dict[tuple[str, str], list[ImportedExchange]] = {}
    for exchange in exchanges:
        accepted = exchange.status is not None and 200 <= exchange.status < 300
        if accepted and exchange.method in WRITE_METHODS and _readable(exchange):
            samples = grouped.setdefault((exchange.method, _named(exchange.template)), [])
            if len(samples) < _MAX_SAMPLES:
                samples.append(exchange)
    return [_shape(method, template, samples) for (method, template), samples in grouped.items()]


def _json_type(content_type: str) -> bool:
    return content_type == "application/json" or content_type.endswith("+json")


def _readable(exchange: ImportedExchange) -> bool:
    """A sample with a body that was not understood says nothing reliable about the route."""
    body, sent_as = exchange.request_body, exchange.request_content_type
    if body is None:
        return True
    if not isinstance(body, dict | list) or body == {"_truncated": True} or sent_as is None:
        return False
    return _json_type(sent_as) or (isinstance(body, dict) and sent_as in (URLENCODED, MULTIPART))


def _named(template: str) -> str:
    """``/users/{id}/orders/{id}`` to ``/users/{userId}/orders/{id}``: one name per placeholder."""
    parts = template.split("/")
    used: set[str] = set()
    for at in range(len(parts) - 1, -1, -1):
        found = _PLACEHOLDER.fullmatch(parts[at])
        if not found:
            continue
        name = found.group(1)
        if name in used:
            before = re.sub(r"\W", "", parts[at - 1]).removesuffix("s") or "parent"
            name = f"{before}Id" if f"{before}Id" not in used else f"{before}Id{at}"
            parts[at] = f"{{{name}}}"
        used.add(name)
    return "/".join(parts)


def _shape(method: str, template: str, samples: list[ImportedExchange]) -> OperationShape:
    params = [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in _PLACEHOLDER.findall(template)
    ]
    return OperationShape(
        method=method,
        template=template,
        params=params + _query(samples),
        body=_body(samples),
        source=Source.TRAFFIC,
    )


def _query(samples: list[ImportedExchange]) -> list[ParamShape]:
    sent = [dict(parse_qsl(urlsplit(s.url).query, keep_blank_values=True)) for s in samples]
    schema = object_schema(sent, from_text=True)
    return [
        ParamShape(name=name, location="query", required=name in schema["required"], schema_=sub)
        for name, sub in schema["properties"].items()
    ]


def _body(samples: list[ImportedExchange]) -> BodyShape | None:
    with_body = [s for s in samples if s.request_body is not None]
    if not with_body:
        return None
    content_type = Counter(s.request_content_type for s in with_body).most_common(1)[0][0]
    bodies: list[Any] = [s.request_body for s in with_body if s.request_content_type == content_type]
    from_text = content_type in (URLENCODED, MULTIPART)
    schema = schema_of(bodies, from_text=from_text)
    return BodyShape(content_type=str(content_type), schema_=schema)


def _merged_schema(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    if not old or not new:
        return old or new
    kinds = {old.get("type"), new.get("type")}
    if kinds == {"object"}:
        mine, theirs = old.get("properties", {}), new.get("properties", {})
        names = [n for n in dict.fromkeys([*mine, *theirs]) if is_field_name(n)]
        required = [n for n in old.get("required", []) if n in new.get("required", [])]
        properties = {n: _merged_schema(mine.get(n, {}), theirs.get(n, {})) for n in names}
        return {"type": "object", "properties": properties, "required": required}
    if kinds == {"array"}:
        return {"type": "array", "items": _merged_schema(old.get("items", {}), new.get("items", {}))}
    if old == new:
        return old
    return {"type": "number" if kinds == {"integer", "number"} else "string"}


def merge_shape(old: OperationShape, new: OperationShape) -> OperationShape:
    """A later import adds fields; it requires only what both imports had."""
    body = new.body or old.body
    if old.body and new.body:
        schema = _merged_schema(old.body.schema_, new.body.schema_)
        body = new.body.model_copy(update={"schema_": schema})
    before = {(p.location, p.name): p for p in old.params}
    after = {(p.location, p.name): p for p in new.params}
    params = []
    for key in dict.fromkeys([*before, *after]):
        param = after.get(key) or before[key]
        both = key in before and key in after and before[key].required and after[key].required
        params.append(param.model_copy(update={"required": param.location == "path" or both}))
    return new.model_copy(update={"body": body, "params": params})
