"""Schemas from a description, rewritten as bounded, self-contained JSON Schema 2020-12.

The description belongs to the target, so it is untrusted: only local references
are followed, the expansion has a depth and a node budget, keywords of the wrong
type are dropped, and ``pattern`` is removed so that the target's regular
expression never runs here.
"""

from __future__ import annotations

import datetime
from typing import Any
from urllib.parse import unquote

from services.api_specs import _MAX_NODES, _fits

MAX_DEPTH = 6
MAX_NODES = 20_000
MAX_CHARS = 200_000  # text one operation may hold; a node budget does not bound a long string
MAX_STRING = 1_000
_HUGE = 2**63
_MAX_HOPS = 32  # references followed, or values nested, before giving up
CUT = "x-fkx-cut"  # this part of the schema was not expanded: nothing can be built from it
PATTERN = "x-fkx-pattern"  # a pattern was removed: a made-up value may be refused
_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})
_COUNTS = frozenset({"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"})
_NUMBERS = frozenset({"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"})
_FLAGS = frozenset({"readOnly", "writeOnly", "nullable", "uniqueItems"})
_VALUES = frozenset({"const", "default", "example"})
_BRANCHES = frozenset({"anyOf", "oneOf"})
_UNSUPPORTED = frozenset(
    {"not", "if", "then", "else", "dependentRequired", "dependentSchemas", "prefixItems", "contains",
     "unevaluatedProperties", "unevaluatedItems", "discriminator", "$dynamicRef", "$recursiveRef"}
)  # fmt: skip
_NOT_JSON = object()


class TooLarge(Exception):
    """The description expands past its node budget."""


def too_big(node: Any) -> bool:
    """True for a document that YAML aliases make expand without end."""
    try:
        return not _fits(node, [_MAX_NODES])
    except RecursionError:
        return True


class Expander:
    """Expands the schemas of one operation; they share one node budget."""

    def __init__(self, doc: dict[str, Any], nodes: int = MAX_NODES, chars: int = MAX_CHARS) -> None:
        self.doc, self.left, self.chars = doc, nodes, chars
        self.notes: list[str] = []

    def _spend(self) -> None:
        self.left -= 1
        if self.left < 0:
            raise TooLarge

    def spend_text(self, text: str) -> str:
        """A name or value that will be stored with the shape, once per place it is used."""
        self.chars -= len(text)
        if self.chars < 0 or len(text) > MAX_STRING:
            raise TooLarge
        return text

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def _lookup(self, ref: Any) -> Any:
        """The target of a local reference. Anything else is noted and never fetched."""
        if not isinstance(ref, str) or not ref.startswith("#/"):
            self.note("a reference outside the document was not followed")
            return None
        node: Any = self.doc
        for part in ref[2:].split("/"):
            key = unquote(part).replace("~1", "/").replace("~0", "~")
            if isinstance(node, list) and key.isdigit() and int(key) < len(node):
                node = node[int(key)]
            elif isinstance(node, dict) and key in node:
                node = node[key]
            else:
                self.note("a reference points at nothing")
                return None
        return node

    def resolve(self, node: Any) -> dict[str, Any]:
        """A parameter, request body or example, through its chain of references."""
        for _ in range(_MAX_HOPS):
            self._spend()
            if not isinstance(node, dict):
                return {}
            if "$ref" not in node:
                return node
            node = self._lookup(node["$ref"])
        return {}

    def schema(self, node: Any, depth: int = 0, refs: tuple[str, ...] = ()) -> dict[str, Any]:
        self._spend()
        if node is True:
            return {}
        if not isinstance(node, dict) or depth >= MAX_DEPTH or len(refs) >= _MAX_HOPS:
            return {CUT: True}
        out: dict[str, Any] = {}
        for key, value in node.items():
            self._keyword(out, str(key), value, depth, refs)
        parts = []
        if "$ref" in node:  # 3.1 lets other keywords stand beside a reference
            ref = node["$ref"]
            target = None if ref in refs else self._lookup(ref)
            parts.append({CUT: True} if target is None else self.schema(target, depth, (*refs, str(ref))))
        branches = node.get("allOf")
        if isinstance(branches, list):
            parts += [self.schema(b, depth, (*refs, "allOf")) for b in branches]
        return _request_side(_from_openapi_30(merge([*parts, out])))

    def _keyword(self, out: dict[str, Any], key: str, value: Any, depth: int, refs: tuple[str, ...]) -> None:
        if key == "properties" and isinstance(value, dict):
            out[key] = {self.spend_text(str(k)): self.schema(v, depth + 1, refs) for k, v in value.items()}
        elif key in ("items", "additionalProperties") and isinstance(value, dict | bool):
            closed = key == "additionalProperties" and isinstance(value, bool)
            out[key] = value if closed else self.schema(value, depth + 1, refs)
        elif key in _BRANCHES and isinstance(value, list) and value:
            out[key] = [self.schema(v, depth, (*refs, key)) for v in value]
        elif key in ("pattern", "patternProperties"):
            out[PATTERN] = True
        elif key in _UNSUPPORTED:
            self.note(f"{key} is not supported")
        elif (kept := self._scalar(key, value)) is not _NOT_JSON:
            out[key] = kept

    def _scalar(self, key: str, value: Any) -> Any:
        """``value`` if it is a supported keyword holding the right kind of thing."""
        # Larger than any real bound; a 400-digit integer overflows the float arithmetic later on.
        number = isinstance(value, int | float) and not isinstance(value, bool) and -_HUGE <= value <= _HUGE
        if key in _VALUES:
            return self.copy(value)
        if key in ("enum", "examples", "required") and isinstance(value, list) and value:
            kept = [v for v in (self.copy(v) for v in value) if v is not _NOT_JSON]
            return [v for v in kept if isinstance(v, str)] if key == "required" else kept or _NOT_JSON
        if key == "type":
            names = value if isinstance(value, list) else [value]
            if not names or not all(isinstance(n, str) and n in _TYPES for n in names):
                return _NOT_JSON
            # A copy without repeats: a million-entry list shared by reference would be stored at every use.
            kept = [self.spend_text(n) for n in dict.fromkeys(names)]
            return kept if isinstance(value, list) else kept[0]
        good = (
            (key in _COUNTS and isinstance(value, int) and number and value >= 0)
            or (key in _NUMBERS and number and (key != "multipleOf" or value > 0))
            or (key in (_FLAGS | {"exclusiveMinimum", "exclusiveMaximum"}) and isinstance(value, bool))
            or (key == "format" and isinstance(value, str) and len(value) <= MAX_STRING)
        )
        if good and isinstance(value, str):
            self.spend_text(value)
        return value if good else _NOT_JSON

    def copy(self, value: Any, level: int = 0) -> Any:
        """A JSON-safe copy of an example or a default, counted against the budget."""
        self._spend()
        if level >= _MAX_HOPS:
            return _NOT_JSON
        if isinstance(value, dict | list):
            pairs = value.items() if isinstance(value, dict) else enumerate(value)
            named = isinstance(value, dict)
            done = [(self.spend_text(str(k)) if named else str(k), self.copy(v, level + 1)) for k, v in pairs]
            safe = [(k, None if v is _NOT_JSON else v) for k, v in done]
            return dict(safe) if isinstance(value, dict) else [v for _, v in safe]
        if isinstance(value, datetime.date):  # YAML turns 2026-01-02 into a date
            return value.isoformat()
        if isinstance(value, str):  # a long example or default is left out, not cut
            return self.spend_text(value) if len(value) <= MAX_STRING else _NOT_JSON
        if value is None or isinstance(value, bool):
            return value
        # A 4,000-digit integer is megabytes once it is referenced often; the comparison drops
        # NaN and infinity as well.
        if not isinstance(value, int | float) or not -_HUGE <= value <= _HUGE:
            return _NOT_JSON
        self.spend_text(str(value))
        return value


def merge(parts: list[dict[str, Any]]) -> dict[str, Any]:
    """``allOf`` as one schema: properties and required add up, the tighter bound wins."""
    out: dict[str, Any] = {}
    for part in parts:
        for key, value in part.items():
            if key == "properties":
                have = out.get(key, {})
                both = {n: merge([have[n], s]) if n in have else s for n, s in value.items()}
                out[key] = {**have, **both}
            elif key == "required":
                out[key] = list(dict.fromkeys([*out.get(key, []), *value]))
            elif key in ("minimum", "minLength", "minItems") and key in out:
                out[key] = max(out[key], value)
            elif key in ("maximum", "maxLength", "maxItems") and key in out:
                out[key] = min(out[key], value)
            else:
                out[key] = value
    return out


def _from_openapi_30(schema: dict[str, Any]) -> dict[str, Any]:
    if schema.pop("nullable", False) and isinstance(schema.get("type"), str):
        schema["type"] = [schema["type"], "null"]
    for flag, bound in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
        # Short-circuit matters: a numeric bound (3.1) must stay where it is.
        if isinstance(schema.get(flag), bool) and schema.pop(flag) and bound in schema:
            schema[flag] = schema.pop(bound)
    return schema


def _request_side(schema: dict[str, Any]) -> dict[str, Any]:
    """A read-only property is required in responses only: it has no place in a request."""
    properties = schema.get("properties", {})
    gone = {name for name, sub in properties.items() if sub.get("readOnly")}
    if gone:
        schema["properties"] = {k: v for k, v in properties.items() if k not in gone}
        schema["required"] = [name for name in schema.get("required", []) if name not in gone]
    return schema
