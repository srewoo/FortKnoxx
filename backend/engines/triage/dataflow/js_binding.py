"""Value of a binding: the union of all its definitions, plus alias/escape checks."""

from __future__ import annotations

from typing import Any

from . import js_model as jm
from .js_index import FileIndex
from .js_params import param_value
from .js_scope import WRAPPERS, Binding, Def
from .js_values import FUNCTION, flat, mix, nested, raw_tainted, rebuilt
from .values import CLEAN, UNKNOWN, Val

_MAX_STEPS = 6000
_MAX_DEPTH = 60


class Budget:
    """Shared across files so helper chains cannot blow up."""

    def __init__(self) -> None:
        self.steps = _MAX_STEPS

    def spend(self) -> bool:
        self.steps -= 1
        return self.steps > 0


class BindingMixin:
    index: FileIndex
    budget: Budget
    overrides: dict[int, Val]
    memo: dict[int, Val]
    active: set[int]
    cycles: int

    def binding_value(self, binding: Binding) -> Val:
        key = id(binding)
        if key in self.memo:
            return self.memo[key]
        if key in self.active:
            self.cycles += 1
            return CLEAN  # least fixpoint: a self reference adds nothing
        if not self.budget.spend() or len(self.active) > _MAX_DEPTH:
            return UNKNOWN
        self.active.add(key)
        before = self.cycles
        try:
            out = self._checked(binding, self._merged(binding))
        finally:
            self.active.discard(key)
        if self.cycles == before:
            self.memo[key] = out
        return out

    def _merged(self, binding: Binding) -> Val:
        if binding.kind in {"function", "class"}:
            return FUNCTION if not binding.writes else UNKNOWN
        if binding.kind == "import":
            return self.import_value(binding)
        if self._shared_global(binding):
            return UNKNOWN
        plain = [(d, self._def_value(d)) for d in binding.defs]
        extra = [self.eval(node) for node in binding.writes]
        if len(plain) == 1 and not extra:
            return plain[0][1]
        values = [v for _, v in plain]
        out = mix([*values, *extra])
        if raw_tainted(out) and not self._certain(plain, extra):
            return UNKNOWN
        if any(v.kind == "container" for v in values):
            return rebuilt(out, [*values, *extra])
        return Val(taint=out.taint, sanitized_for=out.sanitized_for)

    def _certain(self, plain: list[tuple[Def, Val]], extra: list[Val]) -> bool:
        """Is the taint present on every path? Otherwise do not *confirm*."""
        if any(raw_tainted(v) for v in extra):
            return True
        real = [v for d, v in plain if d.kind != "undefined"]
        return bool(real) and all(raw_tainted(v) or v.kind == "request" for v in real)

    def _shared_global(self, binding: Binding) -> bool:
        """Top-level ``var``/``let`` of a classic script can be rewritten elsewhere."""
        top = binding.scope.type == "program"
        return top and not self.index.is_module and binding.kind in {"var", "let"}

    def _def_value(self, spec: Def) -> Val:
        if spec.kind == "undefined":
            val = CLEAN
        elif spec.kind == "unknown":
            val = UNKNOWN
        elif spec.kind == "param":
            override = self.overrides.get(spec.fn.id, {}) if self.overrides else {}
            val = override[spec.index] if spec.index in override else param_value(self.index, spec)
        elif spec.kind == "keys":
            val = flat(self.eval(spec.node))
        elif spec.kind == "elem":
            val = self.member(self.eval(spec.node), None)
        else:
            val = self.eval(spec.node)
        for step in spec.path:
            val = self.member(val, step)
        if spec.default is not None:
            val = mix([val, self.eval(spec.default)])
        return val

    # ------------------------------------------------------------ aliasing
    def _checked(self, binding: Binding, val: Val) -> Val:
        """A mutable value that leaks out of view may be changed behind our back."""
        if val.kind != "container" or raw_tainted(val):
            return val
        if binding.exported or any(self._escapes(ref, nested(val)) for ref in binding.refs):
            return UNKNOWN
        return val

    def _escapes(self, ref: Any, deep: bool) -> bool:
        node, parent, members = ref, ref.parent, 0
        while parent is not None and (
            parent.type in WRAPPERS
            or (
                parent.type in {"member_expression", "subscript_expression"}
                and parent.child_by_field_name("object") == node
            )
        ):
            members += parent.type not in WRAPPERS
            node, parent = parent, parent.parent
        if parent is None:
            return True
        kind = parent.type
        if kind == "call_expression" and parent.child_by_field_name("function") == node:
            prop = node.child_by_field_name("property")
            name = self.index.text(prop)
            mutator = name in jm.ARRAY_MUTATORS and members == 1  # recorded as a write
            return not (mutator or (not deep and name in jm.READ_METHODS))
        if members and not deep:
            return False
        return not self._reads_only(node, parent, deep)

    def _reads_only(self, node: Any, parent: Any, deep: bool) -> bool:
        kind = parent.type
        if kind in {"assignment_expression", "augmented_assignment_expression"}:
            return parent.child_by_field_name("left") == node
        if kind == "binary_expression":
            op = self.index.text(parent.child_by_field_name("operator"))
            return op not in {"||", "&&", "??"}
        if kind in {"unary_expression", "template_substitution", "if_statement"}:
            return True
        if kind == "variable_declarator":
            return parent.child_by_field_name("name") == node
        if kind == "spread_element":
            return not deep
        if kind == "arguments":
            return self.pure_consumer(parent.parent, deep)
        return kind in {"expression_statement", "member_expression"}
