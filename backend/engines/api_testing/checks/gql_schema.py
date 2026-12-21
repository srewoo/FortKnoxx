"""Introspection-driven discovery of a self-referential query path for the depth test (FK-GQL002)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from engines.api_testing.checks.gql_common import parse, post, query_body
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession

_TYPE_REF = "kind name ofType { kind name ofType { kind name ofType { kind name } } }"
INTROSPECTION_QUERY = (
    "query FkSchema { __schema { queryType { name } types { name kind "
    f"fields {{ name type {{ {_TYPE_REF} }} }} }} }} }}"
)


@dataclass(frozen=True)
class DepthSpec:
    """A root field and a cycle of nested fields that can be repeated to any depth.

    ``cycle_fields`` is e.g. ``("friends",)`` (User.friends -> User) or
    ``("author", "posts")``. Supply it by hand when introspection is off.
    """

    root_field: str
    cycle_fields: tuple[str, ...]

    def query(self, depth: int, leaf: str = "__typename") -> str:
        """A query with ``depth`` nested selections below the root field."""
        fields = [self.cycle_fields[i % len(self.cycle_fields)] for i in range(max(depth - 1, 0))]
        return (f"{{ {self.root_field} " + "".join(f"{{ {f} " for f in fields)
                + f"{{ {leaf} }}" + " }" * len(fields) + " }")


def _named(type_ref: Any) -> str | None:
    while isinstance(type_ref, dict) and type_ref.get("name") is None:
        type_ref = type_ref.get("ofType")
    return type_ref.get("name") if isinstance(type_ref, dict) else None


def _edges(types: list[dict[str, Any]]) -> dict[str, list[tuple[str, str]]]:
    objects = {t["name"] for t in types if t.get("kind") in ("OBJECT", "INTERFACE")
               and not str(t.get("name", "")).startswith("__")}
    return {t["name"]: [(f["name"], tgt) for f in t.get("fields") or [] if (tgt := _named(f.get("type"))) in objects]
            for t in types if t.get("name") in objects}


def _cycle_from(graph: dict[str, list[tuple[str, str]]], start: str) -> tuple[str, ...] | None:
    """Shortest field path leading from ``start`` back to ``start``."""
    queue: deque[tuple[str, tuple[str, ...]]] = deque([(start, ())])
    seen: set[str] = set()
    while queue:
        node, path = queue.popleft()
        for field_name, target in graph.get(node, []):
            if target == start:
                return (*path, field_name)
            if target not in seen:
                seen.add(target)
                queue.append((target, (*path, field_name)))
    return None


def depth_spec_from_schema(doc: Any) -> DepthSpec | None:
    """First root field whose type sits on a cycle; ``None`` when the schema has no cycle."""
    schema = (doc.get("data") or {}).get("__schema") if isinstance(doc, dict) else None
    if not isinstance(schema, dict):
        return None
    graph = _edges(schema.get("types") or [])
    root = (schema.get("queryType") or {}).get("name")
    for root_field, target in graph.get(root, []):
        cycle = _cycle_from(graph, target)
        if cycle:
            return DepthSpec(root_field, cycle)
    return None


async def discover_depth_spec(session: IdentitySession, url: str) -> tuple[DepthSpec | None, list[Step]]:
    resp, step, _ = await post("introspect", session, url, query_body(INTROSPECTION_QUERY))
    return depth_spec_from_schema(parse(resp)), [step]


__all__ = ["INTROSPECTION_QUERY", "DepthSpec", "depth_spec_from_schema", "discover_depth_spec"]
