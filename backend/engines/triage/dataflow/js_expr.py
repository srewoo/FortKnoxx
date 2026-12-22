"""Expression evaluator (non-call nodes). Unmodelled syntax is UNKNOWN."""

from __future__ import annotations

from typing import Any

from . import js_model as jm
from .js_index import FileIndex
from .js_scope import WRAPPERS
from .js_values import FUNCTION, REQUEST, container, flat, mix, truth
from .values import CLEAN, NO_CONST, TAINTED, UNKNOWN, Val

_BOOLEAN_OPS = frozenset("== != === !== < > <= >= instanceof in".split())
_STRINGY_OPS = frozenset({"+", "||", "&&", "??"})


class ExprMixin:
    index: FileIndex

    def text(self, node: Any) -> str:
        return self.index.text(node)

    def eval(self, node: Any) -> Val:
        if node is None:
            return UNKNOWN
        if node.type in WRAPPERS:
            inner = node.named_children[-1 if node.type == "type_assertion" else 0]
            return self.eval(inner)
        handler = getattr(self, "_e_" + node.type, None)
        if handler is None or not self.budget.spend():
            return UNKNOWN
        return handler(node)

    # ----------------------------------------------------------- atoms
    def _e_string(self, node: Any) -> Val:
        return Val(const=self.text(node)[1:-1])

    def _e_number(self, node: Any) -> Val:
        try:
            return Val(const=int(self.text(node).replace("_", ""), 0))
        except ValueError:
            return CLEAN

    def _e_true(self, node: Any) -> Val:
        return Val(const=True)

    def _e_false(self, node: Any) -> Val:
        return Val(const=False)

    def _e_null(self, node: Any) -> Val:
        return Val(const=None)

    _e_undefined = _e_null

    def _e_regex(self, node: Any) -> Val:
        return CLEAN

    def _e_identifier(self, node: Any) -> Val:
        name = self.text(node)
        binding = self.index.resolve(name, node)
        if binding is not None:
            return self.binding_value(binding)
        if name in jm.CLEAN_GLOBALS:
            return CLEAN
        if name in jm.DOM_SOURCES:
            return TAINTED
        return REQUEST if name in {"req", "request"} else UNKNOWN

    _e_shorthand_property_identifier = _e_identifier

    def _e_arrow_function(self, node: Any) -> Val:
        return FUNCTION

    _e_function_expression = _e_arrow_function
    _e_function = _e_arrow_function
    _e_function_declaration = _e_arrow_function

    # ----------------------------------------------------------- composites
    def _e_template_string(self, node: Any) -> Val:
        subs = [c for c in node.named_children if c.type == "template_substitution"]
        if not subs:
            return Val(const=self.text(node)[1:-1])
        return mix([self.eval(s.named_children[0]) if s.named_children else UNKNOWN for s in subs])

    def _e_binary_expression(self, node: Any) -> Val:
        op = self.text(node.child_by_field_name("operator"))
        left = self.eval(node.child_by_field_name("left"))
        right = self.eval(node.child_by_field_name("right"))
        if op in _BOOLEAN_OPS:
            return self._compare(op, left, right)
        if op not in _STRINGY_OPS:
            return CLEAN  # arithmetic/bit operators yield numbers
        known = truth(left)
        if known is not None and op in {"||", "&&"}:
            return left if known == (op == "||") else right
        if op == "+" and isinstance(left.const, str) and isinstance(right.const, str):
            return Val(const=left.const + right.const)
        return mix([left, right])

    def _compare(self, op: str, left: Val, right: Val) -> Val:
        a, b = left.const, right.const
        if op in {"===", "!=="} and a is not NO_CONST and b is not NO_CONST:
            same = type(a) is type(b) and a == b
            return Val(const=same == (op == "==="))
        return CLEAN

    def _e_unary_expression(self, node: Any) -> Val:
        op = self.text(node.child_by_field_name("operator"))
        arg = self.eval(node.child_by_field_name("argument"))
        known = truth(arg)
        if op == "!" and known is not None:
            return Val(const=not known)
        return CLEAN

    def _e_update_expression(self, node: Any) -> Val:
        return CLEAN

    def _e_ternary_expression(self, node: Any) -> Val:
        known = truth(self.eval(node.child_by_field_name("condition")))
        then = node.child_by_field_name("consequence")
        other = node.child_by_field_name("alternative")
        if known is not None:
            return self.eval(then if known else other)
        return mix([self.eval(then), self.eval(other)])

    def _e_await_expression(self, node: Any) -> Val:
        return self.eval(node.named_children[0]) if node.named_children else UNKNOWN

    def _e_sequence_expression(self, node: Any) -> Val:
        return self.eval(node.named_children[-1])

    def _e_assignment_expression(self, node: Any) -> Val:
        return self.eval(node.child_by_field_name("right"))

    def _e_augmented_assignment_expression(self, node: Any) -> Val:
        left = node.child_by_field_name("left")
        if self.text(node.child_by_field_name("operator")) in {"+=", "||=", "&&=", "??="}:
            return mix([self.eval(left), self.eval(node.child_by_field_name("right"))])
        return CLEAN

    def _e_spread_element(self, node: Any) -> Val:
        return self.eval(node.named_children[0])

    def _e_array(self, node: Any) -> Val:
        fields: dict[str, Val] = {}
        extra: list[Val] = []
        for i, child in enumerate(c for c in node.named_children if c.type != "comment"):
            if child.type == "spread_element":
                extra.append(self.eval(child))
            else:
                fields[str(i)] = self.eval(child)
        return container(fields, extra)

    def _e_object(self, node: Any) -> Val:
        fields: dict[str, Val] = {}
        extra: list[Val] = []
        for child in node.named_children:
            if child.type == "pair":
                key = child.child_by_field_name("key")
                value = self.eval(child.child_by_field_name("value"))
                if key.type == "computed_property_name":
                    extra += [self.eval(key.named_children[0]), value]
                else:
                    fields[self.text(key).strip("\"'")] = value
            elif child.type == "shorthand_property_identifier":
                fields[self.text(child)] = self.eval(child)
            elif child.type == "spread_element":
                extra.append(self.eval(child))
            elif child.type != "comment":
                extra.append(UNKNOWN)  # method / getter
        return container(fields, extra)

    # ----------------------------------------------------------- access
    def _e_member_expression(self, node: Any) -> Val:
        path = self.text(node).replace("?.", ".")
        if path in jm.DOM_SOURCES and self.index.resolve(path.split(".")[0], node) is None:
            return TAINTED
        base = self.eval(node.child_by_field_name("object"))
        prop = self.text(node.child_by_field_name("property"))
        if prop == "length" and base.kind != "request" and base.taint != TAINTED.taint:
            return CLEAN if base.kind == "container" or base.const is not NO_CONST else flat(base)
        return self.member(base, prop)

    def _e_subscript_expression(self, node: Any) -> Val:
        base = self.eval(node.child_by_field_name("object"))
        key = self.eval(node.child_by_field_name("index")).const
        return self.member(base, str(key) if isinstance(key, str | int) else None)

    def member(self, base: Val, key: str | None) -> Val:
        if base.kind == "request":
            if key in jm.REQUEST_TAINTED_ATTRS:
                return TAINTED
            if key in jm.REQUEST_SUBOBJECTS:
                return REQUEST
            return CLEAN if key in jm.REQUEST_SAFE_ATTRS else UNKNOWN
        if base.kind == "function":
            return UNKNOWN
        if base.fields is not None and key is not None and key in base.fields:
            return base.fields[key]
        if base.fields is not None:
            values = list(base.fields.values())
            out = mix(values)
            kind = "container" if any(v.kind == "container" for v in values) else None
            if any(v.kind == "function" for v in values):
                return UNKNOWN
            return Val(taint=out.taint, sanitized_for=out.sanitized_for, kind=kind)
        return flat(base)
