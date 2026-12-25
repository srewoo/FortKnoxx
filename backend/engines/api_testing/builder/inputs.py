"""What is known before building a request: ids in the address, the user's values, needed objects."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.builder import names
from engines.api_testing.builder.catalog import placeholders
from engines.api_testing.builder.depends import Resolver
from engines.api_testing.builder.generate import Inputs
from engines.api_testing.builder.model import NotRun, NotRunReason
from engines.api_testing.builder.plan import Plan
from engines.api_testing.identities import IdentitySession


@dataclass(frozen=True)
class Gathered:
    inputs: Inputs
    blocked: dict[str, NotRunReason] = field(default_factory=dict)  # body field to why it has no id


def _needed_references(schema: Any, held: Any, prefix: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """``(field path, name)`` of required reference fields that nothing supplies yet."""
    if not isinstance(schema, dict) or depth > 6:
        return
    if "items" in schema:
        yield from _needed_references(schema["items"], None, prefix, depth + 1)
    for name in schema.get("required", []):
        sub = schema.get("properties", {}).get(name, {})
        path = f"{prefix}.{name}" if prefix else name
        value = held.get(name) if isinstance(held, Mapping) else None
        if "properties" in sub or "items" in sub:
            yield from _needed_references(sub, value, path, depth + 1)
        elif value is None and names.is_reference(name, sub) and not names.is_owner(name):
            yield path, name


async def gather(
    plan: Plan,
    who: IdentitySession,
    resolver: Resolver,
    chain: tuple[str, ...],
    current: Mapping[str, Any] | None = None,
    wanted: frozenset[str] = frozenset(),
) -> Gathered | NotRun:
    """``NotRun``: the address itself cannot be completed, so nothing can be sent."""
    override = plan.override
    body = dict(override.body or {}) if override and plan.method != "PATCH" else {}
    params = dict(override.params) if override else {}
    path: dict[str, Any] = dict(plan.values)
    for name in placeholders(plan.template):
        if name in path:
            continue
        if plan.method != "POST" or plan.template.rstrip("/").endswith(f"{{{name}}}"):
            # A write to an item lands on the record the caller names, never on one picked here.
            return NotRun(method=plan.method, template=plan.template,
                          reason=NotRunReason.UNRESOLVED_DEPENDENCY, fields=[name])  # fmt: skip
        if name in params:
            continue
        found = await resolver.resolve(name, plan.template, who, chain)
        if isinstance(found, NotRunReason):
            return NotRun(method=plan.method, template=plan.template, reason=found, fields=[name])
        path[name] = found
    references, blocked = {}, {}
    described = plan.shape.body
    if described and plan.method in ("POST", "PUT"):
        held = {**body, **(current or {})}
        for where, name in list(_needed_references(described.schema_, held)):
            found = await resolver.resolve(name, plan.template, who, chain)
            if isinstance(found, NotRunReason):
                blocked[where] = found
            else:
                references[where] = found
    inputs = Inputs(current=current, override=body, param_override=params, references=references,
                    param_references=path, wanted=wanted)  # fmt: skip
    return Gathered(inputs, blocked)
