"""``FileIndex``: declarations plus, in a second pass, references and writes."""

from __future__ import annotations

from typing import Any

from .js_declare import DeclareMixin
from .js_scope import unwrap, walk

_REFERENCES = frozenset({"identifier", "shorthand_property_identifier"})
_MUTATORS = frozenset({"push", "unshift", "splice", "set", "add", "append"})


class FileIndex(DeclareMixin):
    def __init__(self, source: bytes, root: Any) -> None:
        super().__init__(source, root)
        nodes = list(walk(root))
        for node in nodes:
            self.declare_node(node)
        for node in nodes:
            self._reference(node)

    def _reference(self, node: Any) -> None:
        kind = node.type
        if kind in _REFERENCES:
            binding = self.resolve(self.text(node), node)
            if binding is not None:
                binding.refs.append(node)
                if node.parent.type in {"export_specifier", "export_statement"}:
                    binding.exported = True
        elif kind in {"assignment_expression", "augmented_assignment_expression"}:
            self._assignment(node)
        elif kind == "for_in_statement" and node.child_by_field_name("kind") is None:
            self._write_targets(node.child_by_field_name("left"), node.child_by_field_name("right"))
        elif kind == "call_expression":
            self._call(node)
        elif kind == "with_statement":
            self.dynamic.append(node)
        elif kind == "variable_declarator" and node.parent.parent.type == "export_statement":
            name = node.child_by_field_name("name")
            binding = self.resolve(self.text(name), node)
            if binding is not None:
                binding.exported = True

    def base_binding(self, node: Any):
        """The binding at the root of ``a.b[c].d``."""
        node = unwrap(node)
        while node is not None and node.type in {"member_expression", "subscript_expression"}:
            node = unwrap(node.child_by_field_name("object"))
        if node is None or node.type != "identifier":
            return None
        return self.resolve(self.text(node), node)

    def _assignment(self, node: Any) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        augmented = node.type == "augmented_assignment_expression"
        if self.text(left) in {"module.exports", "exports"} or self.text(left).startswith("exports."):
            self.is_module = True
        target = unwrap(left)
        if target.type == "identifier":
            binding = self.resolve(self.text(target), target)
            if binding is None:
                return
            if augmented:
                binding.writes.append(node if self._numeric(node) else right)
            else:
                binding.writes.append(node)  # plain reassignment: evaluated as ``=``
        else:
            self._write_targets(target, right)

    def _numeric(self, node: Any) -> bool:
        return self.text(node.child_by_field_name("operator")) not in {"+=", "||=", "&&=", "??="}

    def _write_targets(self, target: Any, value: Any) -> None:
        """Member writes and destructuring assignment: merge ``value`` into each base."""
        if target.type in {"member_expression", "subscript_expression"}:
            binding = self.base_binding(target)
            if binding is not None:
                binding.writes.append(value)
            return
        for node in walk(target):
            if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
                binding = self.resolve(self.text(node), node)
                if binding is not None:
                    binding.writes.append(value)

    def _call(self, node: Any) -> None:
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        values = list(args.named_children) if args is not None and args.type == "arguments" else []
        if self.text(fn) == "eval":
            self.dynamic.append(node)
        if self.text(fn) == "Object.assign" and values:
            binding = self.base_binding(values[0])
            if binding is not None:
                binding.writes.extend(values[1:])
        if fn.type != "member_expression":
            return
        if self.text(fn.child_by_field_name("property")) in _MUTATORS:
            binding = self.base_binding(fn.child_by_field_name("object"))
            if binding is not None:
                binding.writes.extend(values)
