"""Expression evaluation for the Go dataflow verifier."""

from __future__ import annotations

import operator
from dataclasses import replace
from typing import Any

from . import go_model as gm
from .go_nodes import expressions, field, named, string_value, text
from .go_values import CLEAN, TAINTED, UNKNOWN, Cell, Val, doubtful, fresh, mix
from .values import NO_CONST, Taint

_COMPARE = {
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}
_ARITHMETIC = {"+": operator.add, "-": operator.sub, "*": operator.mul}
_LITERALS = frozenset({"float_literal", "imaginary_literal", "rune_literal", "nil", "iota"})


class ExprMixin:
    family: str

    def eval(self, node: Any) -> Val:
        if node is None:
            return CLEAN
        if node.type in _LITERALS:
            return CLEAN
        handler = getattr(self, "_e_" + node.type, None)
        if handler is not None:
            return handler(node)
        for child in named(node):
            self.eval(child)  # still visit calls inside unmodelled expressions
        return UNKNOWN

    def eval_all(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(n) for n in nodes]

    def _e_true(self, node: Any) -> Val:
        return Val(const=True)

    def _e_false(self, node: Any) -> Val:
        return Val(const=False)

    def _e_int_literal(self, node: Any) -> Val:
        try:
            return Val(const=int(text(node), 0))
        except ValueError:
            return CLEAN

    def _e_interpreted_string_literal(self, node: Any) -> Val:
        value = string_value(node)
        return Val(const=NO_CONST if value is None else value)

    _e_raw_string_literal = _e_interpreted_string_literal

    def _e_identifier(self, node: Any) -> Val:
        name = text(node)
        local = self.env.lookup(name)
        if local is not None:
            return local
        if name in self.consts:
            return self.consts[name]
        return self.outer_name(name)

    def _e_expression_list(self, node: Any) -> Val:
        return mix(self.eval_all(named(node)))

    def _e_parenthesized_expression(self, node: Any) -> Val:
        items = named(node)
        return self.eval(items[0]) if items else UNKNOWN

    _e_variadic_argument = _e_parenthesized_expression

    def _e_unary_expression(self, node: Any) -> Val:
        op = node.children[0].type
        inner = self.eval(field(node, "operand"))
        if op == "<-":
            return UNKNOWN  # channel receive
        if op == "!" and isinstance(inner.const, bool):
            return Val(const=not inner.const)
        if op == "-" and type(inner.const) is int:
            return Val(const=-inner.const)
        if op in {"&", "*"}:
            return inner
        return Val(taint=inner.taint, raw=inner.raw)

    def _e_binary_expression(self, node: Any) -> Val:
        left, right = self.eval(field(node, "left")), self.eval(field(node, "right"))
        op = node.children[1].type if len(node.children) > 1 else ""
        a, b = left.const, right.const
        both = a is not NO_CONST and b is not NO_CONST and type(a) is type(b)
        if op in {"&&", "||"}:
            stop = op == "||"
            if a is stop or b is stop:
                return Val(const=stop)
            return Val(const=not stop) if a is (not stop) and b is (not stop) else CLEAN
        if op in _COMPARE:
            return Val(const=_COMPARE[op](a, b)) if both else CLEAN
        if op == "+":
            return self.concat(left, right, _ARITHMETIC[op](a, b) if both else NO_CONST)
        if both and op in _ARITHMETIC and type(a) is int:
            return Val(const=_ARITHMETIC[op](a, b))
        return mix([left, right])

    def concat(self, left: Val, right: Val, value: Any = NO_CONST) -> Val:
        """``left + right``; a ``filepath.Base`` result stays clean only at the end."""
        head = mix([left])
        tail = right if right.base_only else mix([right])
        if tail.base_only:
            return Val(taint=head.taint, raw=tail.underlying(), base_only=True, const=value)
        out = mix([head, tail])
        prefix = left.const if isinstance(left.const, str) else self.prefixes.get(id(left), "")
        if self.family == "ssrf" and prefix and gm.ABSOLUTE_PREFIX.match(prefix) and tail.escaped:
            out = Val(raw=out.underlying())
        result = Val(out.taint, value, raw=out.raw, escaped=out.escaped)
        if prefix:
            self.remember_prefix(result, prefix)
        return result

    def remember_prefix(self, val: Val, prefix: str) -> None:
        self.prefixes[id(val)] = prefix
        self.keep_alive.append(val)

    def _e_selector_expression(self, node: Any) -> Val:
        operand, member = field(node, "operand"), text(field(node, "field"))
        qualified = self.qualified(node)
        if qualified is not None:
            if qualified in gm.SOURCE_VALUES:
                return TAINTED
            if qualified == "net/http.DefaultClient":
                return fresh(kind="client")
            return UNKNOWN
        base = self.eval(operand)
        if base.kind == "request":
            return self._request_member(member)
        if node.parent is not None and node.parent.type != "call_expression":
            self.escapes(base)  # a field or method value may be used to mutate
        return Val(taint=base.level(), cell=base.cell or Cell(), raw=base.raw)

    def _request_member(self, member: str) -> Val:
        if member in gm.REQUEST_MEMBERS:
            return fresh(Taint.TAINTED, kind="request")
        if member in {"Writer"}:
            return fresh(kind="writer")
        return fresh(Taint.TAINTED)

    def _e_index_expression(self, node: Any) -> Val:
        base = self.eval(field(node, "operand"))
        self.eval(field(node, "index"))
        if base.kind == "request":
            return TAINTED
        return Val(taint=base.level(), cell=base.cell, raw=base.raw)

    def _e_slice_expression(self, node: Any) -> Val:
        base = self.eval(field(node, "operand"))
        for part in ("start", "end", "capacity"):
            self.eval(field(node, part))
        out = Val(taint=base.level(), cell=base.cell, raw=base.raw)
        # Cutting escaped text can undo the escaping.
        return replace(out, taint=doubtful(base.raw).taint) if base.raw > out.taint else out

    def _e_type_assertion_expression(self, node: Any) -> Val:
        return self.eval(field(node, "operand"))

    def _e_type_conversion_expression(self, node: Any) -> Val:
        inner = self.eval(field(node, "operand"))
        out = mix([inner])
        return Val(out.taint, cell=inner.cell or Cell(), raw=out.raw)

    def _e_composite_literal(self, node: Any) -> Val:
        kind = field(node, "type")
        cell = Cell()
        is_map = kind is not None and kind.type == "map_type"
        values = self._literal_values(field(node, "body"), cell, is_map)
        for val in values:
            cell.add(val.stored())
        plain = kind is not None and kind.type in {"slice_type", "array_type", "map_type", "struct_type"}
        plain = plain or kind is not None and text(kind) in self.plain_structs
        if not plain:
            cell.add(Taint.UNKNOWN)  # named type: its methods are not modelled
        if kind is not None and self.is_client_type(kind):
            return Val(cell=cell, kind="client")
        return Val(cell=cell)

    def _literal_values(self, body: Any, cell: Cell, is_map: bool) -> list[Val]:
        out: list[Val] = []
        stack = named(body)
        while stack:
            cur = stack.pop()
            if cur.type in {"literal_element", "literal_value"}:
                stack.extend(named(cur))
            elif cur.type == "keyed_element":
                parts = named(cur)
                stack.extend(parts if is_map or not self._is_field_name(parts[0]) else parts[1:])
            else:
                val = self.eval(cur)
                if val.cell is not None:
                    cell.union(val.cell)
                out.append(val)
        return out

    def _is_field_name(self, key: Any) -> bool:
        """A bare unbound identifier used as key names a struct field."""
        node = named(key)[0] if key.type == "literal_element" and named(key) else key
        name = text(node)
        return node.type in {"identifier", "field_identifier"} and self.env.lookup(name) is None

    def _e_func_literal(self, node: Any) -> Val:
        self.run_closure(node)
        return CLEAN

    def values_of(self, node: Any) -> list[Val]:
        return self.eval_all(expressions(node))
