"""How one operation is built: which shape, and what earlier rejections taught."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from engines.api_testing.builder.encode import prepare
from engines.api_testing.builder.generate import Inputs, Instance, generate
from engines.api_testing.builder.model import (
    BodyShape,
    NotRun,
    OperationShape,
    PreparedRequest,
    ValueSource,
)
from engines.api_testing.builder.normalise import MAX_DEPTH
from engines.api_testing.builder.openapi_body import JSON


def _with_field(schema: dict[str, Any], path: str) -> None:
    """Demand the dotted field ``path``, adding it as text where the shape did not know it."""
    name, _, rest = path.partition(".")
    if schema.get("type") == "array":
        _with_field(schema.setdefault("items", {"type": "object"}), path)
        return
    if schema.get("type", "object") != "object":
        return
    properties = schema.setdefault("properties", {})
    if rest:
        _with_field(properties.setdefault(name, {"type": "object"}), rest)
    else:
        properties.setdefault(name, {"type": "string"})
    required = schema.setdefault("required", [])
    if name not in required:
        required.append(name)


@dataclass(frozen=True)
class Draft:
    """One generated instance, kept so that an accepted request can be sent again changed."""

    shape: OperationShape
    instance: Instance
    body: BodyShape | None

    def changed(self, values: Mapping[str, Any]) -> Draft:
        """With fields a check sets on purpose, whether or not the shape declares them."""
        built = self.instance.body if isinstance(self.instance.body, dict) else {}
        sources = self.instance.value_sources | dict.fromkeys(values, ValueSource.CHECK)
        instance = replace(self.instance, body={**built, **values}, has_body=True, value_sources=sources)
        return replace(self, instance=instance, body=self.body or BodyShape(content_type=JSON))

    def prepare(self, base_url: str) -> PreparedRequest | NotRun:
        return prepare(self.shape, base_url, self.instance, self.body)


def _paths(schema: dict[str, Any], prefix: str = "", depth: int = 0) -> set[str]:
    found: set[str] = set()
    if depth > MAX_DEPTH:
        return found
    found |= _paths(schema["items"], prefix, depth + 1) if "items" in schema else set()
    for name, sub in schema.get("properties", {}).items():
        found |= {f"{prefix}{name}"} | _paths(sub, f"{prefix}{name}.", depth + 1)
    return found


@dataclass(frozen=True)
class Recipe:
    shape: OperationShape
    body_index: int = 0  # which of the shape's content types
    added: frozenset[str] = frozenset()  # body fields a rejection named
    every_field: bool = False

    @property
    def bodies(self) -> list[BodyShape]:
        return [self.shape.body, *self.shape.other_bodies] if self.shape.body else []

    def _body(self) -> BodyShape | None:
        if not self.bodies:
            return BodyShape(content_type=JSON, schema_={"type": "object"}) if self.added else None
        body = self.bodies[self.body_index]
        if not self.added:
            return body
        schema = copy.deepcopy(body.schema_) or {"type": "object"}
        for path in sorted(self.added):
            _with_field(schema, path)
        return body.model_copy(update={"schema_": schema})

    def declared(self) -> set[str]:
        """The field names and dotted paths the shape itself knows."""
        names = {p.name for p in self.shape.params}
        return names.union(*(_paths(body.schema_) for body in self.bodies))

    def draft(self, inputs: Inputs, overlay: Mapping[str, Any] | None = None) -> Draft | NotRun:
        """``overlay``: fields the check sets on purpose."""
        body = self._body()
        inputs = replace(
            inputs, wanted=inputs.wanted | self.added, every_field=inputs.every_field or self.every_field
        )
        shape = self.shape.model_copy(update={"body": body})
        instance = generate(shape, inputs, body)
        if isinstance(instance, NotRun):
            return instance
        draft = Draft(shape, instance, body)
        return draft.changed(overlay) if overlay else draft

    def build(
        self, base_url: str, inputs: Inputs, overlay: Mapping[str, Any] | None = None
    ) -> PreparedRequest | NotRun:
        draft = self.draft(inputs, overlay)
        return draft if isinstance(draft, NotRun) else draft.prepare(base_url)
