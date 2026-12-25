"""Simple statements, assignment and binding for the Python dataflow verifier."""

from __future__ import annotations

from typing import Any

from .python_env import Env, assigned_names
from .python_shared import SharedMixin
from .values import CLEAN, NO_CONST, UNKNOWN, ListModel, MapModel, Taint, Val, combine, join


class StmtMixin(SharedMixin):
    env: Env
    uncertain: bool
    dead_hit: bool
    pinned: set[str]
    family: str
    target_row: int
    end_row: int
    sink_taints: list[Taint]

    def run_block(self, node: Any) -> bool:
        """Execute statements in order; ``False`` when control cannot fall through."""
        if node is None:
            return True
        return all(self.run_stmt(stmt) for stmt in node.named_children)

    def run_stmt(self, node: Any) -> bool:
        handler = getattr(self, "_s_" + node.type, None)
        if handler is None:
            self.uncertain = True  # unmodelled statement (match, py2 print, ...): fail open
            return True
        return handler(node)

    def _mark_dead(self, node: Any) -> None:
        if node is not None and node.start_point[0] <= self.end_row and node.end_point[0] >= self.target_row:
            self.dead_hit = True

    # ------------------------------------------------------------ simple
    def _s_comment(self, node: Any) -> bool:
        return True

    _s_pass_statement = _s_comment
    _s_future_import_statement = _s_comment

    def _s_expression_statement(self, node: Any) -> bool:
        for child in node.named_children:
            if child.type == "augmented_assignment":
                self._s_augmented_assignment(child)
            else:
                self.eval(child)
        return True

    def _s_assert_statement(self, node: Any) -> bool:
        self.eval_all(list(node.named_children))
        return True

    def _s_return_statement(self, node: Any) -> bool:
        recorded = len(self.sink_taints)
        val = self.eval(node.named_children[0]) if node.named_children else CLEAN
        in_target = node.start_point[0] <= self.end_row and node.end_point[0] >= self.target_row
        # ``return HttpResponse(x)``: the response-building call is the sink, not the return.
        if self.family == "xss" and in_target and len(self.sink_taints) == recorded:
            self._add_sink([val])
        return False

    def _s_raise_statement(self, node: Any) -> bool:
        self.eval_all(list(node.named_children))
        return False

    def _s_break_statement(self, node: Any) -> bool:
        return False

    _s_continue_statement = _s_break_statement

    def _s_delete_statement(self, node: Any) -> bool:
        for name in assigned_names(node, self.text):
            self.env.pop(name, None)
        return True

    def _s_global_statement(self, node: Any) -> bool:
        for child in node.named_children:
            name = self.text(child)
            self.pinned.add(name)
            self.env[name] = UNKNOWN
        return True

    _s_nonlocal_statement = _s_global_statement

    def _s_import_statement(self, node: Any) -> bool:
        for name in assigned_names(node, self.text):
            self.env[name] = UNKNOWN
        return True

    _s_import_from_statement = _s_import_statement

    def _s_function_definition(self, node: Any) -> bool:
        self.env[self.text(node.child_by_field_name("name"))] = UNKNOWN
        self._share_with_nested(node)
        return True

    _s_class_definition = _s_function_definition

    def _s_decorated_definition(self, node: Any) -> bool:
        return self.run_stmt(node.child_by_field_name("definition"))

    # ------------------------------------------------------------ binding
    def assign(self, node: Any) -> Val:
        right = node.child_by_field_name("right")
        if right is None:  # bare annotation ``x: int``
            return CLEAN
        val = self.eval(right)
        self.bind(node.child_by_field_name("left"), val)
        return val

    def bind(self, target: Any, val: Val) -> None:
        kind = target.type
        if kind == "identifier":
            name = self.text(target)
            self.env[name] = self._doubted(val) if name in self.pinned else val
        elif kind in {"pattern_list", "tuple_pattern", "list_pattern", "tuple", "list", "expression_list"}:
            self._unpack(target, val)
        elif kind in {"list_splat_pattern", "parenthesized_expression"}:
            self.bind(target.named_children[0], val.flat())
        elif kind == "subscript":
            self._store_subscript(target, val)
        elif kind == "attribute":
            self._escape([val])  # ``o.x = parts``: a second name we do not follow
            self._taint_name(target.child_by_field_name("object"), val)

    def _unpack(self, target: Any, val: Val) -> None:
        targets = list(target.named_children)
        model = val.container
        plain = not any(t.type == "list_splat_pattern" for t in targets)
        if isinstance(model, ListModel) and model.exact and plain and len(model.items) == len(targets):
            for t, item in zip(targets, model.items, strict=True):
                self.bind(t, item)
        else:
            self._escape_inner([val])  # ``first, *rest = rows`` names the inner lists
            piece = val.flat() if model is not None else val.edited()
            for t in targets:
                self.bind(t, piece)

    def _store_subscript(self, target: Any, val: Val) -> None:
        base = self.eval(target.child_by_field_name("value"))
        index_node = target.child_by_field_name("subscript")
        index = self.eval(index_node).const if index_node is not None else NO_CONST
        model = base.container
        if isinstance(model, MapModel):
            model.put(index, val)
        elif isinstance(model, ListModel):
            if model.exact and isinstance(index, int) and 0 <= index < len(model.items):
                model.items[index] = val
            else:
                model.add(val)
                model.exact = False
        else:
            self._taint_name(target.child_by_field_name("value"), val)

    def _taint_name(self, node: Any, val: Val) -> None:
        while node is not None and node.type in {"attribute", "subscript"}:
            node = node.child_by_field_name("object" if node.type == "attribute" else "value")
        if node is not None and node.type == "identifier":
            name = self.text(node)
            if name in self.env:
                self._replace(name, join(self.env[name], val.flat()))

    def _s_augmented_assignment(self, node: Any) -> bool:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        val = self.eval(right)
        if left.type != "identifier":
            self.bind(left, val)
            return True
        name = self.text(left)
        old = self.env.get(name, UNKNOWN)
        if isinstance(old.container, ListModel) and isinstance(val.container, ListModel):
            old.container.items.extend(val.container.items)
            old.container.exact = old.container.exact and val.container.exact
            return True
        const = NO_CONST
        if (
            old.const is not NO_CONST
            and type(old.const) is type(val.const)
            and self.text(node.child_by_field_name("operator")) == "+="
        ):
            const = old.const + val.const
        merged = combine([old, val])
        result = Val(
            taint=merged.taint,
            sanitized_for=merged.sanitized_for,
            const=const,
            has_unknown=merged.has_unknown,
        )
        if old.container is not None:
            self._replace(name, result)  # ``list +=`` changes the object itself
        else:
            self.env[name] = result
        if name in self.pinned:
            self.env[name] = join(self.env[name], UNKNOWN)
        return True
