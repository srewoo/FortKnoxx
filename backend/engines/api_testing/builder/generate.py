"""An instance of an operation: its path, query and body values, or why there is none."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.builder import names
from engines.api_testing.builder.model import (
    BodyShape,
    NotRun,
    NotRunReason,
    OperationShape,
    ParamShape,
    ValueSource,
)
from engines.api_testing.builder.values import NOTHING
from engines.api_testing.builder.walk import OMIT, At, Unbuildable, Walk, branch


@dataclass(frozen=True)
class Inputs:
    """What is known before building. Every id here is one this scan is allowed to name."""

    current: Mapping[str, Any] | None = None  # the object as it is now
    override: Mapping[str, Any] = field(default_factory=dict)  # the user's example body
    param_override: Mapping[str, Any] = field(default_factory=dict)
    references: Mapping[str, Any] = field(default_factory=dict)  # body field path to id
    param_references: Mapping[str, Any] = field(default_factory=dict)
    wanted: frozenset[str] = frozenset()  # body field paths the check needs
    every_field: bool = False


@dataclass(frozen=True)
class Instance:
    path: dict[str, Any]
    query: dict[str, Any]
    body: Any
    has_body: bool
    value_sources: dict[str, ValueSource]


def generate(shape: OperationShape, inputs: Inputs, body: BodyShape | None = None) -> Instance | NotRun:
    """``body``: one of the shape's other content types, in place of its first."""
    if shape.blocker:
        return _not_run(shape, shape.blocker, shape.blocker_fields)
    body = body or shape.body
    values: dict[str, dict[str, Any]] = {"path": {}, "query": {}}
    problems, sources = _params(shape.template.rstrip("/"), shape.params, inputs, values)
    walk = Walk(dict(inputs.references), inputs.wanted, inputs.every_field, replaces=shape.method == "PUT")
    built = None
    if body is not None:
        try:
            built = walk.value(_root(body), _at_root(body, inputs), needed=True)
        except Unbuildable as failed:
            problems += failed.problems
    if problems:
        return _why(shape, problems)
    return Instance(values["path"], values["query"], built, body is not None, {**sources, **walk.sources})


def _root(body: BodyShape) -> dict[str, Any]:
    """A body that says nothing about itself is an object."""
    declared = any(k in body.schema_ for k in ("type", "properties", "items", "anyOf", "oneOf"))
    return body.schema_ if declared else {"type": "object", **body.schema_}


def _at_root(body: BodyShape, inputs: Inputs) -> At:
    example = next((e for e in body.examples if isinstance(e, dict)), NOTHING)
    current = NOTHING if inputs.current is None else dict(inputs.current)
    override = dict(inputs.override) if inputs.override else NOTHING
    return At(current=current, override=override, example=example)


def _path_value(template: str, name: str, held: Any, override: Any, inputs: Inputs) -> tuple[Any, Any]:
    """The resolver's id first, then the user's, then the object's own.

    An object's bare ``id`` is its own, so it only fills the last place in the path.
    """
    if name in inputs.param_references:
        return NOTHING, NOTHING
    parents = name.lower() in ("id", "_id", "uuid") and not template.endswith(f"{{{name}}}")
    return (NOTHING if parents or override is not NOTHING else held), override


def _params(
    template: str, params: list[ParamShape], inputs: Inputs, values: dict[str, dict[str, Any]]
) -> tuple[list[tuple[NotRunReason, str]], dict[str, ValueSource]]:
    """Fill ``values``. Path parameters and ids are only ever taken, never made up."""
    walk = Walk(dict(inputs.param_references))
    current = inputs.current or {}
    problems: list[tuple[NotRunReason, str]] = []
    for param in params:
        name, override = param.name, inputs.param_override.get(param.name, NOTHING)
        if names.is_method_override(name) or (not param.required and override is NOTHING):
            continue
        example = NOTHING if param.example is None else param.example
        held = current.get(name, NOTHING)
        if param.location == "path":
            held, override = _path_value(template, name, held, override, inputs)
        at = At(name, name, f"{param.location}:{name}", held, override, example)
        names_a_record = param.location == "path" or names.is_owner(name)
        try:
            if names.is_privilege(name):
                value = walk.only_override(at, needed=True)
            elif names_a_record or names.is_reference(name, branch(param.schema_)):
                value = walk.reference(param.schema_, at, needed=True)
            else:
                value = walk.value(param.schema_, at, needed=True)
        except Unbuildable as failed:
            problems += failed.problems
            continue
        if value is not OMIT:
            values[param.location][name] = value
    return problems, walk.sources


def _not_run(shape: OperationShape, reason: NotRunReason, fields: list[str]) -> NotRun:
    return NotRun(
        method=shape.method, template=shape.template, reason=reason, fields=fields, source=shape.source
    )


def _why(shape: OperationShape, problems: list[tuple[NotRunReason, str]]) -> NotRun:
    """Missing objects are reported first: they are what the dependency resolver can supply."""
    missing = NotRunReason.UNRESOLVED_DEPENDENCY
    reason = missing if any(r is missing for r, _ in problems) else problems[0][0]
    return _not_run(shape, reason, list(dict.fromkeys(f for r, f in problems if r is reason)))
