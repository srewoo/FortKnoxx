"""OpenAPI 3 and Swagger 2 documents as operation shapes.

The document comes from the target or its repository. Nothing in it chooses the
host a request goes to: ``servers`` and ``host`` are ignored, and a path that
could leave the registered base address is skipped.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

import yaml

from engines.api_testing.builder.model import NotRunReason, OperationShape, ParamShape, Source
from engines.api_testing.builder.normalise import MAX_CHARS, MAX_NODES, Expander, TooLarge, too_big
from engines.api_testing.builder.openapi_body import body_shapes, examples_of
from engines.api_testing.identities import AUTH_HEADERS
from services.api_specs import _HEAD, _VERSION, _base_path, find_specs
from utils.bounded_yaml import BoundedSafeLoader

logger = logging.getLogger(__name__)
_METHODS = ("get", "post", "put", "patch", "delete")
_MAX_LIVE_BYTES = 5_000_000
_MAX_DOCUMENT_NODES = 2_000_000  # all operations together
_MAX_DOCUMENT_CHARS = 5_000_000
_MAX_SHAPE_CHARS = 256 * 1024  # one stored shape, far under Mongo's document limit
_MAX_PATH = 2000
_UNSAFE_PATH = re.compile(r"[?#\\\s\x00-\x1f\x7f]|(?:^|/)(?:\.|%2e){1,2}(?=/|$)", re.IGNORECASE)
# Supplied by the signed-in session or by the HTTP client, never by the builder.
_SUPPLIED_HEADERS = AUTH_HEADERS | {"content-type", "accept"}
_STYLES = frozenset({"matrix", "label", "simple", "form", "spaceDelimited", "pipeDelimited", "deepObject"})
_COLLECTION_FORMATS = {
    "multi": ("form", True),
    "csv": ("form", False),
    "ssv": ("spaceDelimited", False),
    "pipes": ("pipeDelimited", False),
}


def load_spec(text: str) -> dict[str, Any] | None:
    """A description fetched from the application, or None when this is not one."""
    if len(text.encode(errors="replace")) > _MAX_LIVE_BYTES or not _VERSION.search(text[:_HEAD]):
        return None
    try:
        doc = _decode(text)
    except Exception as exc:  # noqa: BLE001 - the loader raises KeyError and IndexError on tagged text
        logger.warning("Could not read the fetched API description: %s", type(exc).__name__)
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) else None


def _decode(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Not the C loader: deeply nested text overflows its stack and kills the process.
        return yaml.load(text, Loader=BoundedSafeLoader)  # noqa: S506 - a safe loader


async def shapes_from_text(text: str) -> list[OperationShape]:
    def parse() -> list[OperationShape]:
        doc = load_spec(text)
        return parse_spec(doc) if doc else []

    return await asyncio.to_thread(parse)


def repository_shapes(repo_path: str) -> list[OperationShape]:
    """Every operation the checkout describes; the first description of an operation wins."""
    found: dict[tuple[str, str], OperationShape] = {}
    for doc in find_specs(repo_path):
        for shape in parse_spec(doc):
            found.setdefault((shape.method, shape.template), shape)
    return list(found.values())


def _prefix(doc: dict[str, Any]) -> str:
    try:  # the same prefix the route inventory uses, so both name a route alike
        return _base_path(doc)
    except ValueError:  # a server address that is not an address
        return ""


def parse_spec(doc: dict[str, Any]) -> list[OperationShape]:
    paths = doc.get("paths")
    if not isinstance(paths, dict) or too_big(doc):
        logger.warning("An API description was not used: no paths, or it expands without end")
        return []
    base, spent, written = _prefix(doc), 0, 0
    shapes: list[OperationShape] = []
    for path, raw_item in paths.items():
        template = f"{base}{path}"
        if not _is_safe(str(path), template):
            logger.warning("Skipped a path that could leave the target: %r", template[:80])
            continue
        item = _path_item(doc, raw_item)
        for method in (m for m in _METHODS if m in item):
            operation = item[method] if isinstance(item[method], dict) else {}
            expander = Expander(
                doc,
                MAX_NODES if spent < _MAX_DOCUMENT_NODES else 0,
                MAX_CHARS if written < _MAX_DOCUMENT_CHARS else 0,
            )
            shapes.append(_operation(expander, method.upper(), template, item, operation))
            spent += MAX_NODES - max(expander.left, 0)
            written += MAX_CHARS - max(expander.chars, 0)
    return shapes


def _is_safe(path: str, template: str) -> bool:
    plain = path.startswith("/") and template.startswith("/") and not template.startswith("//")
    return plain and len(template) <= _MAX_PATH and not _UNSAFE_PATH.search(template)


def _path_item(doc: dict[str, Any], raw: Any) -> dict[str, Any]:
    try:
        item = Expander(doc).resolve(raw)
    except TooLarge:
        return {}
    return {str(k).lower(): v for k, v in item.items()}


def _operation(
    expander: Expander, method: str, template: str, item: dict[str, Any], operation: dict[str, Any]
) -> OperationShape:
    base: dict[str, Any] = {"method": method, "template": template, "source": Source.SPEC}
    try:
        declared = _declared(expander, item.get("parameters"), operation.get("parameters"))
        params = [_param(expander, p) for p in declared if p["in"] in ("path", "query")]
        params += _undeclared(template, params)
        bodies, unwritable = body_shapes(expander, method, operation, declared)
    except TooLarge:
        return _too_large(base)
    blocker, fields = None, _unsendable(declared)
    if fields:
        blocker = NotRunReason.UNSUPPORTED_PARAMETER
    elif unwritable and not bodies:
        blocker, fields = NotRunReason.UNSUPPORTED_CONTENT_TYPE, unwritable
    shape = OperationShape(
        **base,
        params=params,
        body=bodies[0] if bodies else None,
        other_bodies=bodies[1:],
        notes=expander.notes,
        blocker=blocker,
        blocker_fields=fields,
    )
    # The budgets count text and nodes; this bounds what is kept, whatever filled it.
    return shape if len(shape.model_dump_json()) <= _MAX_SHAPE_CHARS else _too_large(base)


def _too_large(base: dict[str, Any]) -> OperationShape:
    note = "the description of this operation is too large"
    return OperationShape(**base, blocker=NotRunReason.UNSATISFIABLE_CONSTRAINT, notes=[note])


def _declared(expander: Expander, shared: Any, own: Any) -> list[dict[str, Any]]:
    """Path-level parameters, replaced by the operation's own of the same place and name."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in [*(shared if isinstance(shared, list) else []), *(own if isinstance(own, list) else [])]:
        param = expander.resolve(raw)
        if isinstance(param.get("name"), str) and isinstance(param.get("in"), str):
            found[(param["in"], param["name"])] = param
    return list(found.values())


def _unsendable(declared: list[dict[str, Any]]) -> list[str]:
    """Required header and cookie parameters: the builder sends neither."""
    return [
        p["name"][:80]
        for p in declared
        if p["in"] in ("header", "cookie")
        and p.get("required") is True
        and not (p["in"] == "header" and p["name"].lower() in _SUPPLIED_HEADERS)
    ]


def _undeclared(template: str, params: list[ParamShape]) -> list[ParamShape]:
    declared = {p.name for p in params if p.location == "path"}
    return [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in dict.fromkeys(re.findall(r"\{([^}]+)\}", template))
        if n not in declared
    ]


def _param(expander: Expander, param: dict[str, Any]) -> ParamShape:
    location = param["in"]
    if "swagger" in expander.doc:
        schema = {"type": "string"} if param.get("type") == "file" else expander.schema(param)
        style, explode = _COLLECTION_FORMATS.get(str(param.get("collectionFormat", "csv")), ("form", False))
        style = "simple" if location == "path" else style
    else:
        if "content" in param:
            expander.note(f"parameter {param['name'][:80]} is described by content, which is not supported")
        schema = expander.schema(param.get("schema", {}))
        default = "simple" if location == "path" else "form"
        style = param["style"] if str(param.get("style")) in _STYLES else default
        explode = param["explode"] if isinstance(param.get("explode"), bool) else style == "form"
    examples = examples_of(expander, param)
    return ParamShape(
        name=expander.spend_text(param["name"]),
        location=location,
        required=location == "path" or param.get("required") is True,
        schema_=schema,
        style=style,
        explode=explode,
        example=examples[0] if examples else None,
    )
