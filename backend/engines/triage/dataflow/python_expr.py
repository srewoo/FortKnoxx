"""Expression evaluator for the Python dataflow verifier (non-call nodes).

Every handler returns a ``Val``; anything not modelled returns UNKNOWN so a
finding is never refuted on the strength of syntax we do not understand.
"""

from __future__ import annotations

import ast
from typing import Any

from . import python_model as pm
from .values import (
    CLEAN,
    NO_CONST,
    TAINTED,
    UNKNOWN,
    ListModel,
    MapModel,
    Taint,
    Val,
    combine,
    join,
)

_FOLD_BINOPS = {"+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b}
_FOLD_CMPS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
}


def truth(val: Val) -> bool | None:
    """Python truthiness when ``val`` is a known constant, else ``None``."""
    return None if val.const is NO_CONST else bool(val.const)


class ExprMixin:
    src: bytes
    env: dict[str, Val]
    imports: dict[str, str]

    def text(self, node: Any) -> str:
        return (
            self.src[node.start_byte : node.end_byte].decode("utf-8", "replace") if node is not None else ""
        )

    def dotted(self, node: Any) -> str | None:
        """``a.b.c`` for a pure identifier/attribute chain, else ``None``."""
        if node is None:
            return None
        if node.type == "identifier":
            return self.text(node)
        if node.type == "attribute":
            base = self.dotted(node.child_by_field_name("object"))
            return f"{base}.{self.text(node.child_by_field_name('attribute'))}" if base else None
        return None

    def names_of(self, node: Any) -> list[str]:
        """Candidate spellings of a callee: as written, and import-resolved."""
        written = self.dotted(node)
        if not written:
            return []
        head, _, rest = written.partition(".")
        full = self.imports.get(head)
        return [written, full + ("." + rest if rest else "")] if full else [written]

    def eval(self, node: Any) -> Val:
        handler = getattr(self, "_e_" + node.type, None)
        return handler(node) if handler is not None else UNKNOWN

    def eval_all(self, nodes: list[Any]) -> list[Val]:
        return [self.eval(n) for n in nodes]

    # ----------------------------------------------------------- atoms
    def _e_identifier(self, node: Any) -> Val:
        name = self.text(node)
        if name in self.env:
            return self.env[name]
        if self.session is not None and (found := self.session.constant(name)) is not None:
            return found
        return Val(taint=Taint.TAINTED, kind="request") if name == "request" else UNKNOWN

    def _e_integer(self, node: Any) -> Val:
        return Val(const=ast.literal_eval(self.text(node).replace("_", "")))

    _e_float = _e_true = _e_false = _e_none = _e_integer  # all plain literals

    def _e_string(self, node: Any) -> Val:
        parts = [c for c in node.named_children if c.type == "interpolation"]
        if not parts:
            try:
                return Val(const=ast.literal_eval(self.text(node)))
            except (ValueError, SyntaxError):
                return CLEAN
        inner = []
        for p in parts:
            expr = p.child_by_field_name("expression")
            inner.append(self.eval(expr) if expr is not None else UNKNOWN)
            inner.extend(_spec_values(self, p))
        return combine(inner)

    def _e_concatenated_string(self, node: Any) -> Val:
        vals = self.eval_all(list(node.named_children))
        if all(isinstance(v.const, str) for v in vals):
            return Val(const="".join(v.const for v in vals))
        return combine(vals)

    # ----------------------------------------------------------- composites
    def _e_parenthesized_expression(self, node: Any) -> Val:
        return self.eval(node.named_children[0]) if node.named_children else UNKNOWN

    def _e_attribute(self, node: Any) -> Val:
        written = self.dotted(node)
        if written in pm.TAINTED_NAMES and written.split(".")[0] not in self.env:
            return TAINTED
        unbound = bool(written) and written.split(".")[0] not in self.env
        if unbound and self.session is not None and (found := self.session.constant(written)) is not None:
            return found
        base = self.eval(node.child_by_field_name("object"))
        attr = self.text(node.child_by_field_name("attribute"))
        if base.kind == "request":
            if attr in pm.REQUEST_SAFE_ATTRS:
                return CLEAN
            return TAINTED if attr in pm.REQUEST_TAINTED_ATTRS else UNKNOWN
        if attr in pm.MUTATORS and base.container is not None:
            self._escape([base])  # ``add = parts.append`` writes whenever called
        return base.flat()

    def _e_subscript(self, node: Any) -> Val:
        base = self.eval(node.child_by_field_name("value"))
        index_node = node.child_by_field_name("subscript")
        index = self.eval(index_node) if index_node is not None else UNKNOWN
        model = base.container
        sliced = index_node is None or index_node.type == "slice"
        if isinstance(model, MapModel) or (isinstance(model, ListModel) and not sliced):
            return base.item(index.const)
        self._escape_inner([base])  # ``g[:]`` shares the inner lists
        return base.flat() if model is not None else base.edited()

    def _e_slice(self, node: Any) -> Val:
        self.eval_all(list(node.named_children))
        return CLEAN

    def _e_binary_operator(self, node: Any) -> Val:
        left = self.eval(node.child_by_field_name("left"))
        right = self.eval(node.child_by_field_name("right"))
        op = self.text(node.child_by_field_name("operator"))
        fold = _FOLD_BINOPS.get(op)
        if fold and left.const is not NO_CONST and type(left.const) is type(right.const):
            try:
                return Val(const=fold(left.const, right.const))
            except TypeError:
                pass
        self._escape_inner([left, right])  # ``g + []`` shares the inner lists
        return combine([left, right])

    def _e_boolean_operator(self, node: Any) -> Val:
        vals = self.eval_all(list(node.named_children))
        self._escape(vals)  # ``parts or []`` may be ``parts`` itself
        return combine(vals)

    def _e_unary_operator(self, node: Any) -> Val:
        arg = self.eval(node.child_by_field_name("argument"))
        if isinstance(arg.const, int | float) and not isinstance(arg.const, bool):
            op = self.text(node.child_by_field_name("operator"))
            return Val(const=-arg.const if op == "-" else arg.const)
        return combine([arg])

    def _e_not_operator(self, node: Any) -> Val:
        arg = self.eval(node.child_by_field_name("argument"))
        known = truth(arg)
        return CLEAN if known is None else Val(const=not known)

    def _e_comparison_operator(self, node: Any) -> Val:
        vals = self.eval_all(list(node.named_children))
        ops = [c.type for c in node.children if not c.is_named]
        if len(vals) == 2 and len(ops) == 1 and ops[0] in _FOLD_CMPS:
            a, b = vals[0].const, vals[1].const
            if a is not NO_CONST and b is not NO_CONST and type(a) is type(b):
                return Val(const=_FOLD_CMPS[ops[0]](a, b))
        return CLEAN

    def _e_conditional_expression(self, node: Any) -> Val:
        then, cond, other = node.named_children[:3]
        known = truth(self.eval(cond))
        if known is True:
            return self.eval(then)
        if known is False:
            return self.eval(other)
        either = [self.eval(then), self.eval(other)]
        self._escape(either)  # the result is one of these objects, not a copy
        return join(*either)

    def _e_await(self, node: Any) -> Val:
        return self.eval(node.named_children[0]) if node.named_children else UNKNOWN

    def _e_named_expression(self, node: Any) -> Val:
        value = self.eval(node.child_by_field_name("value"))
        self.env[self.text(node.child_by_field_name("name"))] = value
        return value

    def _e_assignment(self, node: Any) -> Val:
        return self.assign(node)

    def _e_list(self, node: Any) -> Val:
        items, exact = [], True
        for child in node.named_children:
            if child.type in {"list_splat", "parenthesized_list_splat"}:
                exact = False
                splatted = self.eval(child.named_children[0])
                self._escape_inner([splatted])  # ``[*rows]`` shares the inner lists
                items.append(splatted.flat())
            else:
                items.append(self.eval(child))
        return Val(container=ListModel(items=items, exact=exact))

    _e_tuple = _e_list
    _e_expression_list = _e_list

    def _e_set(self, node: Any) -> Val:
        val = self._e_list(node)
        val.container.exact = False  # type: ignore[union-attr]
        return val

    def _e_dictionary(self, node: Any) -> Val:
        model = MapModel()
        for child in node.named_children:
            if child.type == "pair":
                key = self.eval(child.child_by_field_name("key"))
                model.put(key.const, self.eval(child.child_by_field_name("value")))
            else:  # ``**other`` or a comprehension: contents unknown
                model.put(NO_CONST, UNKNOWN)
        return Val(container=model)


def _spec_values(flow: ExprMixin, interp: Any) -> list[Val]:
    spec = interp.child_by_field_name("format_specifier")
    if spec is None:
        return []
    return [
        flow.eval(c.child_by_field_name("expression"))
        for c in spec.named_children
        if c.type == "format_expression" and c.child_by_field_name("expression") is not None
    ]
