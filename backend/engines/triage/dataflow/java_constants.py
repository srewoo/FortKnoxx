"""Fields of one Java file that provably hold a constant."""

from __future__ import annotations

from typing import Any

from .java_jdk import INERT_ANNOTATIONS
from .values import NO_CONST, Val


class ConstantsMixin:
    """Requires: root, text, eval, field_consts."""

    root: Any
    field_consts: dict[str, Val]

    def _index_constant_fields(self) -> None:
        """Fields that hold a compile-time constant for the whole file.

        ``static final`` fields with a literal initialiser, plus fields with a
        literal initialiser that are never assigned anywhere else in the file
        (Java's "effectively final"). Lets ``if (PRIVATE_FINAL_TRUE)`` /
        ``if (privateFive == 5)`` guards fold instead of forking.
        """
        assigned: set[str] = set()
        candidates: dict[str, Any] = {}
        stack = [self.root]
        while stack:
            n = stack.pop()
            if n.type == "field_declaration":
                for decl in (c for c in n.named_children if c.type == "variable_declarator"):
                    value = decl.child_by_field_name("value")
                    if value is not None and self._closed_to_others(n):
                        candidates[self.text(decl.child_by_field_name("name"))] = value
            elif n.type in {"assignment_expression", "update_expression"}:
                target = n.child_by_field_name("left") or (n.named_children[0] if n.named_children else None)
                if target is not None:
                    assigned.add(self.text(target).split(".")[-1])
            stack.extend(n.named_children)
        for name, value in candidates.items():
            if name in assigned:
                continue
            folded = self.eval(value)
            if folded.const is not NO_CONST:
                self.field_consts[name] = folded

    def _closed_to_others(self, declaration: Any) -> bool:
        """Only this file can set the field: not injected, and final or private."""
        modifiers = [c for c in declaration.children if c.type == "modifiers"]
        if any(a.type.endswith("annotation") for c in modifiers for a in c.children):
            return False  # @Value, @Autowired, @Inject ... fill it from outside
        words = {w for c in modifiers for w in self.text(c).split()}
        if "final" in words:
            return True
        return "private" in words and not self._bound_by_annotation(declaration)

    def _bound_by_annotation(self, declaration: Any) -> bool:
        """An enclosing class carries an annotation that may generate or bind setters."""
        node = declaration.parent
        while node is not None:
            for modifiers in (c for c in node.children if c.type == "modifiers"):
                for item in (a for a in modifiers.children if a.type.endswith("annotation")):
                    if self.text(item.child_by_field_name("name")).split(".")[-1] not in INERT_ANNOTATIONS:
                        return True
            node = node.parent
        return False
