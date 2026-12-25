"""Expression evaluation for the Java dataflow verifier (tree-sitter AST)."""

from __future__ import annotations

from typing import Any

from .java_calls import CallsMixin
from .java_fields import as_text
from .values import CLEAN, NO_CONST, UNKNOWN, Taint, Val, combine, const, join

_ARITH = {
    "+": lambda a, b: a + b if not (isinstance(a, str) or isinstance(b, str)) else f"{a}{b}",
    "-": lambda a, b: a - b,
    "*": lambda a, b: a * b,
    "/": lambda a, b: int(a / b) if isinstance(a, int) and isinstance(b, int) else a / b,
    "%": lambda a, b: a % b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "&&": lambda a, b: bool(a) and bool(b),
    "||": lambda a, b: bool(a) or bool(b),
}


class ExprMixin(CallsMixin):
    """Requires: self.text(node), self.env (dict), self.call_local(name, args, node)."""

    env: dict[str, Val]

    def text(self, node: Any) -> str:  # pragma: no cover - provided by host class
        raise NotImplementedError

    def call_local(
        self, name: str, args: list[Val], node: Any, cls: str | None = None
    ) -> Val | None:  # pragma: no cover
        raise NotImplementedError

    def on_call(
        self, kind: str, name: str, receiver: Val, args: list[Val], node: Any
    ) -> None:  # pragma: no cover
        return None

    def eval(self, node: Any) -> Val:
        if node is None:
            return CLEAN
        handler = getattr(self, f"_e_{node.type}", None)
        if handler is not None:
            return handler(node)
        if node.type.endswith("_literal") or node.type in {"true", "false"}:
            return self._literal(node)
        self.uncertain = True
        return combine([self.eval(c) for c in node.named_children]) if node.named_children else UNKNOWN

    # ---------------------------------------------------------------- leaves
    def _literal(self, node: Any) -> Val:
        raw = self.text(node)
        t = node.type
        try:
            if t == "string_literal":
                return const(raw[1:-1].encode().decode("unicode_escape"))
            if t == "character_literal":
                return const(raw[1:-1].encode().decode("unicode_escape"))
            if t in {
                "decimal_integer_literal",
                "hex_integer_literal",
                "octal_integer_literal",
                "binary_integer_literal",
            }:
                return const(int(raw.rstrip("lL").replace("_", ""), 0))
            if t == "decimal_floating_point_literal":
                return const(float(raw.rstrip("fFdD")))
            if t in {"true", "false"}:
                return const(t == "true")
        except (ValueError, UnicodeDecodeError):
            pass
        return CLEAN  # null, class literals, unparseable numerics: never attacker data

    def _e_identifier(self, node: Any) -> Val:
        name = self.text(node)
        if name in self.env:
            return self.env[name]
        if f"this.{name}" in self.env:
            return self.env[f"this.{name}"]
        consts = getattr(self, "field_consts", {})
        if name in consts:
            return consts[name]
        if name in self.fixed_fields:
            return CLEAN
        if self.has_local_class(name) and name[:1].isupper():
            return Val(kind=f"local_object:{name}")  # enables static-call resolution
        # A JDK class carries no data; anything else (inherited field, static
        # import, unknown class) could hold anything.
        return CLEAN if self.is_library(name) else UNKNOWN

    def _e_this(self, node: Any) -> Val:
        return Val(kind="this")

    def _e_parenthesized_expression(self, node: Any) -> Val:
        return self.eval(node.named_children[0]) if node.named_children else CLEAN

    def _e_cast_expression(self, node: Any) -> Val:
        return self.eval(node.child_by_field_name("value"))

    def _e_class_literal(self, node: Any) -> Val:
        return CLEAN

    def _e_lambda_expression(self, node: Any) -> Val:
        if "=" in self.text(node.child_by_field_name("body")).replace("==", ""):
            self.uncertain = True  # it may write a variable or field later on
        self.captured_writes(node)
        return UNKNOWN

    def _e_method_reference(self, node: Any) -> Val:
        self.captured_writes(node)
        return UNKNOWN

    def _e_instanceof_expression(self, node: Any) -> Val:
        return CLEAN  # boolean, value unknown

    # ------------------------------------------------------------ operators
    def _e_binary_expression(self, node: Any) -> Val:
        left = self.eval(node.child_by_field_name("left"))
        right = self.eval(node.child_by_field_name("right"))
        op = self.text(node.child_by_field_name("operator"))
        if left.const is not NO_CONST and right.const is not NO_CONST and op in _ARITH:
            try:
                return const(_ARITH[op](left.const, right.const))
            except (TypeError, ZeroDivisionError, ValueError):
                pass
        if op in {">", "<", ">=", "<=", "==", "!=", "&&", "||"}:
            return CLEAN  # boolean result carries no string payload
        return combine([as_text(left), as_text(right)])

    def _e_unary_expression(self, node: Any) -> Val:
        operand = self.eval(node.child_by_field_name("operand"))
        op = self.text(node.child_by_field_name("operator"))
        if operand.const is not NO_CONST:
            try:
                return const({"!": lambda v: not v, "-": lambda v: -v, "+": lambda v: v}[op](operand.const))
            except (KeyError, TypeError):
                pass
        return Val(taint=operand.taint)

    def _e_ternary_expression(self, node: Any) -> Val:
        cond = self.eval(node.child_by_field_name("condition"))
        yes, no = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        taken = [yes] if cond.const is True else [no] if cond.const is False else [yes, no]
        for branch in taken:
            self.share(branch)  # the result is that object, not a copy of it
        if len(taken) == 1:
            return self.eval(taken[0])
        return join(self.eval(yes), self.eval(no))

    def _e_update_expression(self, node: Any) -> Val:
        return CLEAN

    def _e_assignment_expression(self, node: Any) -> Val:
        left = node.child_by_field_name("left")
        op = self.text(node.child_by_field_name("operator"))
        if self._stored_outside_locals(left):
            self.share(node.child_by_field_name("right"))
        value = self.eval(node.child_by_field_name("right"))
        if op != "=":
            value = combine([self.eval(left), as_text(value)])
        right = node.child_by_field_name("right")
        if left.type == "identifier":
            self.share_widened(right, any(t.endswith("[]") or t == "var" for t in self.declared(left)))
        if right.type == "identifier":
            self.forget_fields(right)  # two names for one object from here on
            value = combine([value, self.eval(right)]) if op != "=" else self.eval(right)
        self.assign(left, value)
        return value

    def _stored_outside_locals(self, target: Any) -> bool:
        """A field or array slot: a second name for the object that we do not follow."""
        if target.type != "identifier":
            return True
        name = self.text(target)
        return name in self.field_names and not (self.frames and name in self.frames[-1].locals)

    # --------------------------------------------------------------- arrays
    def _e_array_access(self, node: Any) -> Val:
        array = self.eval(node.child_by_field_name("array"))
        return array.flat().without_structure()

    def _e_array_initializer(self, node: Any) -> Val:
        for element in node.named_children:
            self.share(element)
        return combine([as_text(self.eval(c)) for c in node.named_children])

    def _e_array_creation_expression(self, node: Any) -> Val:
        init = node.child_by_field_name("value")
        return self.eval(init) if init is not None else CLEAN

    def has_local_class(self, name: str) -> bool:  # pragma: no cover - host class
        return False

    def construct(self, cls: str, args: list[Val]) -> dict[str, Val] | None:  # pragma: no cover
        return None


__all__ = ["ExprMixin", "Taint"]
