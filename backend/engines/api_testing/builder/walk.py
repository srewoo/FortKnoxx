"""Fill one schema, field by field: structure from the schema, each value from the best place."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from typing import Any

from engines.api_testing.builder import names
from engines.api_testing.builder.model import NotRunReason, ValueSource
from engines.api_testing.builder.normalise import CUT, MAX_DEPTH, merge
from engines.api_testing.builder.values import NOTHING, FileValue, satisfies, synthesise

MAX_ITEMS = 3
MAX_PROPERTIES = 100
OMIT: Any = object()


class Unbuildable(Exception):
    def __init__(self, problems: list[tuple[NotRunReason, str]]) -> None:
        super().__init__(problems)
        self.problems = problems


def _fail(path: str, reason: NotRunReason = NotRunReason.UNSATISFIABLE_CONSTRAINT) -> Unbuildable:
    return Unbuildable([(reason, path or "body")])


@dataclass(frozen=True)
class At:
    """A field being filled: its name, and what is already known about its value."""

    name: str = ""
    path: str = ""
    key: str = ""  # how ``value_sources`` names it
    current: Any = NOTHING
    override: Any = NOTHING
    example: Any = NOTHING
    depth: int = 0

    def child(self, name: str, current: Any, override: Any, example: Any) -> At:
        path = f"{self.path}.{name}" if self.path else name
        return At(name, path, path, current, override, example, self.depth + 1)

    def item(self, current: Any, example: Any) -> At:
        return replace(
            self, name="", current=current, override=NOTHING, example=example, depth=self.depth + 1
        )


def branch(schema: dict[str, Any], given: Any = NOTHING) -> dict[str, Any]:
    """One concrete schema out of ``anyOf``, ``oneOf`` and a list of types; null comes last."""
    for key in ("anyOf", "oneOf"):
        if options := schema.get(key):
            rest = {k: v for k, v in schema.items() if k != key}
            real = [merge([rest, o]) for o in options if o.get("type") != "null"] or [rest]
            fits = [o for o in real if given is not NOTHING and satisfies(given, o)]
            return branch((fits or real)[0], given)
    if isinstance(kinds := schema.get("type"), list):
        return {**schema, "type": next((k for k in kinds if k != "null"), "null")}
    return schema


def _kind(schema: dict[str, Any]) -> str:
    return schema.get("type") or (
        "object" if "properties" in schema else "array" if "items" in schema else ""
    )


def _as_declared(schema: dict[str, Any], value: Any) -> Any:
    """An id arrives as text or a number; send it the way the field is declared."""
    schema = branch(schema)
    if schema.get("type") == "array":
        items = value if isinstance(value, list) else [value]
        return [_as_declared(schema.get("items", {}), v) for v in items]
    if schema.get("type") == "integer" and isinstance(value, str) and value.isdigit():
        return int(value)
    if schema.get("type") == "string" and isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return value


def _described(schema: dict[str, Any], example: Any) -> list[tuple[ValueSource, Any]]:
    examples = [v for v in (example, schema.get("example", NOTHING)) if v is not NOTHING]
    examples += schema.get("examples", [])[:1]
    found = [(ValueSource.CONST, schema["const"])] if "const" in schema else []
    found += [(ValueSource.EXAMPLE, v) for v in examples]
    found += [(ValueSource.DEFAULT, schema["default"])] if "default" in schema else []
    return found + [(ValueSource.ENUM, v) for v in schema.get("enum", [])[:1]]


@dataclass
class Walk:
    references: dict[str, Any]  # ids this scan may name, by field path
    wanted: frozenset[str] = frozenset()
    every_field: bool = False
    replaces: bool = False  # a PUT: what the object holds is sent back
    sources: dict[str, ValueSource] = field(default_factory=dict)

    def _take(self, at: At, source: ValueSource, value: Any) -> Any:
        self.sources[at.key] = source
        return value

    def value(self, schema: dict[str, Any], at: At, needed: bool) -> Any:
        if names.is_method_override(at.name):
            return self._refuse(at, needed)
        if names.is_privilege(at.name):
            return self.only_override(at, needed)
        if _kind(branch(schema)) != "object":  # a ``user`` or ``author`` object is an ordinary field
            if names.is_owner(at.name):
                return self._owned(schema, at, needed)
            if names.is_reference(at.name, branch(schema)):
                return self.reference(schema, at, needed)
        if CUT in schema or at.depth > MAX_DEPTH:
            if at.override is not NOTHING:
                return self._take(at, ValueSource.OVERRIDE, at.override)
            raise _fail(at.path)
        schema = branch(schema, at.current if at.current is not NOTHING else at.override)
        if _kind(schema) == "object":
            return self.object(schema, at)
        if _kind(schema) == "array":
            return self._array(schema, at)
        return self._scalar(schema, at)

    def _refuse(self, at: At, needed: bool) -> Any:
        if needed:
            raise _fail(at.path)
        return OMIT

    def only_override(self, at: At, needed: bool) -> Any:
        """Rights are never made up, nor copied from an object."""
        if at.override is not NOTHING:
            return self._take(at, ValueSource.OVERRIDE, at.override)
        return self._refuse(at, needed)

    def reference(self, schema: dict[str, Any], at: At, needed: bool) -> Any:
        """Never from the description: an example id can name a real person's record."""
        for source, value in (
            (ValueSource.CURRENT, at.current),
            (ValueSource.OVERRIDE, at.override),
            (ValueSource.REFERENCE, self.references.get(at.path, NOTHING)),
        ):
            if value is not NOTHING and value is not None:
                return self._take(at, source, _as_declared(schema, value))
        if needed:
            raise _fail(at.path, NotRunReason.UNRESOLVED_DEPENDENCY)
        return OMIT

    def _owned(self, schema: dict[str, Any], at: At, needed: bool) -> Any:
        """Who owns the object is left to the server, unless a check or the user says."""
        kept = replace(at, current=at.current if needed else NOTHING)
        return self.reference(schema, kept, needed=False)

    def _scalar(self, schema: dict[str, Any], at: At) -> Any:
        if at.current is not NOTHING and satisfies(at.current, schema):
            return self._take(at, ValueSource.CURRENT, at.current)
        if at.override is not NOTHING:
            return self._take(at, ValueSource.OVERRIDE, at.override)
        for source, value in _described(schema, at.example):
            if satisfies(value, schema):
                return self._take(at, source, value)
        value = synthesise(schema, at.name)
        if value is NOTHING:
            raise _fail(at.path)
        return self._take(at, ValueSource.SYNTHESISED, value)

    def _included(self, at: At, needed: bool) -> bool:
        wanted = at.path in self.wanted or any(w.startswith(f"{at.path}.") for w in self.wanted)
        if needed or wanted or at.override is not NOTHING:
            return True
        held = self.replaces and at.current is not NOTHING
        return (self.every_field or held) and not names.is_server_named(at.name)

    def object(self, schema: dict[str, Any], at: At) -> dict[str, Any]:
        properties, required = schema.get("properties", {}), schema.get("required", [])
        current, override, example = (
            v if isinstance(v, dict) else {}
            for v in (
                at.current,
                at.override,
                at.example if at.example is not NOTHING else schema.get("example"),
            )
        )
        out: dict[str, Any] = {}
        problems: list[tuple[NotRunReason, str]] = []
        for name in dict.fromkeys([*properties, *required, *override]):
            child = at.child(
                name, current.get(name, NOTHING), override.get(name, NOTHING), example.get(name, NOTHING)
            )
            needed = name in required
            if not self._included(child, needed):
                continue
            before = dict(self.sources)
            try:
                value = self.value(properties.get(name, {}), child, needed)
            except Unbuildable as failed:
                self.sources = before  # an optional part that cannot be built is left out whole
                problems += failed.problems if needed else []
                continue
            if value is not OMIT:
                out[name] = value
        if problems:
            raise Unbuildable(problems)
        if len(out) > MAX_PROPERTIES:
            raise _fail(at.path)
        return out

    def _array(self, schema: dict[str, Any], at: At) -> list[Any]:
        items = schema.get("items", {})
        if isinstance(at.current, list):  # all of it: a PUT with fewer would delete the rest
            built = [self.value(items, at.item(v, NOTHING), True) for v in at.current]
            return [v for v in built if v is not OMIT]
        if at.override is not NOTHING:
            return self._take(at, ValueSource.OVERRIDE, at.override)
        count = 0 if schema.get("maxItems") == 0 else max(schema.get("minItems", 0), 1)
        if count > MAX_ITEMS:
            raise _fail(at.path)
        given = at.example if isinstance(at.example, list) else []
        built = [
            self.value(items, at.item(NOTHING, given[i] if i < len(given) else NOTHING), True)
            for i in range(count)
        ]
        kept = [v for v in built if v is not OMIT]
        if schema.get("uniqueItems") and len({_text(v) for v in kept}) < len(kept):
            raise _fail(at.path)
        return kept


def _text(value: Any) -> str:
    return value.filename if isinstance(value, FileValue) else json.dumps(value, sort_keys=True)
