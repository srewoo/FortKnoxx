"""Evaluate calls to project helpers (same file or a relative import)."""

from __future__ import annotations

from typing import Any

from .js_index import FileIndex
from .js_project import JsProject, exported_node
from .js_scope import FUNCTION_TYPES, Binding, unwrap, walk
from .js_values import mix
from .values import CLEAN, UNKNOWN, Val

_MAX_HELPER_DEPTH = 3


class HelperMixin:
    index: FileIndex
    project: JsProject | None
    path: str | None
    depth: int

    def helper_result(self, fn: Any, args: list[Val]) -> Val | None:
        """Return value of a project function, or ``None`` when not resolvable."""
        target = self._target(unwrap(fn))
        if target is None:
            return None
        node, owner = target
        if self.depth >= _MAX_HELPER_DEPTH or (owner.path, node.id) in self.stack:
            return UNKNOWN
        return owner.run_helper(node, args)

    def _target(self, fn: Any) -> tuple[Any, Any] | None:
        if fn.type == "identifier":
            binding = self.index.resolve(self.text(fn), fn)
            if binding is None or binding.writes:
                return None
            if binding.origin is not None:
                return self._imported(binding.origin[0], binding.origin[1] or "default")
            return self._local_function(binding)
        if fn.type != "member_expression":
            return None
        base = fn.child_by_field_name("object")
        binding = self.index.resolve(self.text(base), base) if base.type == "identifier" else None
        if binding is None or binding.origin is None or binding.writes:
            return None
        if binding.origin[1] not in (None, "default"):
            return None
        return self._imported(binding.origin[0], self.text(fn.child_by_field_name("property")))

    def _local_function(self, binding: Binding) -> tuple[Any, Any] | None:
        if len(binding.defs) != 1 or binding.defs[0].kind != "value" or binding.defs[0].path:
            return None
        node = unwrap(binding.defs[0].node)
        return (node, self) if node is not None and node.type in FUNCTION_TYPES else None

    def _module(self, spec: str) -> Any:
        if self.project is None or self.path is None:
            return None
        found = self.project.resolve(self.path, spec)
        index = self.project.index(found) if found is not None else None
        return None if index is None else self.child(index, str(found))

    def _imported(self, spec: str, name: str) -> tuple[Any, Any] | None:
        owner = self._module(spec)
        node = unwrap(exported_node(owner.index, name)) if owner is not None else None
        return (node, owner) if node is not None and node.type in FUNCTION_TYPES else None

    def import_value(self, binding: Binding) -> Val:
        """An imported *constant* (primitive only: objects are shared and mutable)."""
        spec, name = binding.origin or ("", None)
        owner = self._module(spec) if name and self.depth < _MAX_HELPER_DEPTH else None
        node = exported_node(owner.index, name) if owner is not None else None
        if node is None:
            return UNKNOWN
        val = owner.eval(node)
        return val if val.kind is None and val.taint == CLEAN.taint else UNKNOWN

    def run_helper(self, node: Any, args: list[Val]) -> Val:
        params = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        count = 1 if single is not None else len(params.named_children) if params else 0
        if "generator" in node.type or node.type == "method_definition":
            return UNKNOWN
        if params is not None and any(n.type == "rest_pattern" for n in walk(params)):
            return UNKNOWN  # a rest parameter collects several arguments
        bound = {i: args[i] if i < len(args) else CLEAN for i in range(count)}
        inner = self.child(self.index, self.path)
        inner.overrides = {node.id: bound}
        inner.stack = self.stack | {(self.path, node.id)}
        body = node.child_by_field_name("body")
        if body.type != "statement_block":
            return inner.eval(body)
        returns = [
            n
            for n in walk(body)
            if n.type == "return_statement" and self.index.scope_of(n, function_only=True) == node
        ]
        values = [inner.eval(r.named_children[0]) if r.named_children else CLEAN for r in returns]
        if len(values) == 1:
            return values[0]
        return mix(values) if values else CLEAN
