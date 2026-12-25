"""An instance as bytes on the wire. The address is the registered base plus the path, nothing else."""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from engines.api_testing.builder.generate import Instance
from engines.api_testing.builder.model import (
    BodyShape,
    NotRun,
    NotRunReason,
    OperationShape,
    ParamShape,
    PreparedRequest,
)
from engines.api_testing.builder.names import is_method_override
from engines.api_testing.builder.openapi_body import FORM, MEDIA_TYPE, MULTIPART, media_type
from engines.api_testing.builder.values import FileValue

MAX_BODY = 64 * 1024
_PLACEHOLDER = re.compile(r"\{([^}]+)\}")
_DOTS = re.compile(r"(?:\.|%2e){1,2}", re.IGNORECASE)
_DELIMITERS = {"spaceDelimited": " ", "pipeDelimited": "|"}


def is_dot_segment(text: str) -> bool:
    """``.`` and ``..``, plain or percent-encoded, change which address is meant."""
    return bool(_DOTS.fullmatch(text))


class Unencodable(Exception):
    def __init__(self, reason: NotRunReason, *fields: str) -> None:
        super().__init__(reason, *fields)
        self.reason, self.fields = reason, list(fields)


def prepare(
    shape: OperationShape, base_url: str, instance: Instance | NotRun, body: BodyShape | None = None
) -> PreparedRequest | NotRun:
    if isinstance(instance, NotRun):
        return instance
    body = body or shape.body
    try:
        url = _url(shape, base_url, instance)
        content_type, json_body, content = None, None, None
        if instance.has_body and body is not None:
            content_type, json_body, content = _body(body, instance.body)
    except Unencodable as failed:
        return NotRun(
            method=shape.method,
            template=shape.template,
            reason=failed.reason,
            fields=failed.fields,
            source=shape.source,
        )
    return PreparedRequest(
        method=shape.method,
        url=url,
        content_type=content_type,
        json_body=json_body,
        content=content,
        value_sources=instance.value_sources,
        shape_source=shape.source,
    )


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict | list):
        return json.dumps(value)
    return "" if value is None else str(value)


def _url(shape: OperationShape, base_url: str, instance: Instance) -> str:
    """Shapes come from more than one source, so the template is checked here again."""
    template = shape.template
    plain = template.startswith("/") and not set("?#\\") & set(template)
    if not plain or any(_DOTS.fullmatch(part) for part in template.split("/")):
        raise Unencodable(NotRunReason.UNSUPPORTED_PARAMETER, "path")

    def segment(match: re.Match[str]) -> str:
        name = match.group(1)
        value = instance.path.get(name)
        text = ",".join(map(_text, value)) if isinstance(value, list) else _text(value)
        if text in ("", ".", ".."):  # "." and ".." change which address is meant, even encoded by us
            raise Unencodable(NotRunReason.UNSATISFIABLE_CONSTRAINT, name)
        return quote(text, safe="")

    url = base_url.rstrip("/") + _PLACEHOLDER.sub(segment, template)
    declared = {p.name: p for p in shape.params if p.location == "query"}
    pairs = [
        pair
        for name, value in instance.query.items()
        if not is_method_override(name)
        for pair in _query(declared.get(name), name, value)
    ]
    return f"{url}?{urlencode(pairs)}" if pairs else url


def _query(param: ParamShape | None, name: str, value: Any) -> list[tuple[str, str]]:
    style, explode = (param.style, param.explode) if param else ("form", True)
    if isinstance(value, dict):
        deep = style == "deepObject"
        return [(f"{name}[{k}]" if deep else str(k), _text(v)) for k, v in value.items()]
    if not isinstance(value, list):
        return [(name, _text(value))]
    if explode and style == "form":
        return [(name, _text(v)) for v in value]
    return [(name, _DELIMITERS.get(style, ",").join(map(_text, value)))]


def _clean(value: Any) -> Any:
    """Without method-override keys at any depth."""
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if not is_method_override(str(k))}
    return [_clean(v) for v in value] if isinstance(value, list) else value


def _plain(value: Any) -> Any:
    """A file inside JSON or a form travels as base64."""
    if isinstance(value, FileValue):
        return base64.b64encode(value.data).decode()
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return [_plain(v) for v in value] if isinstance(value, list) else value


def _fields(value: Any) -> list[tuple[str, Any]]:
    """The parts of a form: a list repeats its name, and a null is not sent."""
    if not isinstance(value, dict):
        raise Unencodable(NotRunReason.UNSATISFIABLE_CONSTRAINT, "body")
    spread = ((name, v if isinstance(v, list) else [v]) for name, v in value.items())
    return [(name, item) for name, items in spread for item in items if item is not None]


def _body(shape: BodyShape, value: Any) -> tuple[str, Any, bytes | None]:
    kind = media_type(shape.content_type)
    if kind is None:
        raise Unencodable(NotRunReason.UNSUPPORTED_CONTENT_TYPE, shape.content_type)
    value = _clean(value)
    content_type, json_body, content = kind[0], None, None
    if content_type == FORM:
        content = urlencode([(n, _text(_plain(v))) for n, v in _fields(value)]).encode()
    elif content_type == MULTIPART:
        content_type, content = _multipart(shape, _fields(value))
    else:
        json_body = _plain(value)
    size = len(content) if content is not None else len(json.dumps(json_body).encode())
    if size > MAX_BODY:
        raise Unencodable(NotRunReason.UNSATISFIABLE_CONSTRAINT, "body")
    return content_type, json_body, content


def _multipart(shape: BodyShape, fields: list[tuple[str, Any]]) -> tuple[str, bytes]:
    """Encoded by httpx, which also escapes quotes and line breaks in names."""
    if not fields:
        raise Unencodable(NotRunReason.UNSATISFIABLE_CONSTRAINT, "body")
    parts: list[tuple[str, tuple[Any, ...]]] = []
    for name, value in fields:
        declared = shape.encoding.get(name, "")
        declared = declared if MEDIA_TYPE.fullmatch(declared) else ""  # stored shapes are checked again
        if isinstance(value, FileValue):
            parts.append((name, (value.filename, value.data, declared or value.content_type)))
        elif isinstance(value, dict) or declared.endswith("json"):
            parts.append((name, (None, json.dumps(_plain(value)), declared or "application/json")))
        elif declared:
            parts.append((name, (None, _text(value), declared)))
        else:
            parts.append((name, (None, _text(value))))
    request = httpx.Request("POST", "http://encode.invalid", files=parts)  # never sent
    return request.headers["content-type"], request.read()
