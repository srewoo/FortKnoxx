"""Statement walking for the Java dataflow engine (control flow + joins)."""

from __future__ import annotations

import copy
from typing import Any

from .values import CLEAN, NO_CONST, UNKNOWN, Val, join

_LEAF_STATEMENTS = {
    "local_variable_declaration",
    "expression_statement",
    "return_statement",
    "throw_statement",
    "yield_statement",
    "assert_statement",
}


class StmtMixin:
    """Requires host: eval, text, env, frames, uncertain, _spans_target, _record_sink."""

    def walk(self, node: Any) -> None:
        if node is None:
            return
        # A sink inside a compound statement's header (``if (stmt.execute(q))``)
        # is not a leaf statement; record it here or it would look unreachable.
        for field_name in ("condition", "value", "resources", "init", "update"):
            for header in node.children_by_field_name(field_name):
                if self._spans_target(header):
                    self._record_sink(header)
        handler = getattr(self, f"_s_{node.type}", None)
        if handler is not None:
            handler(node)
        elif node.type in _LEAF_STATEMENTS:
            self._leaf(node)
        elif node.type in {"block", "constructor_body", "program"}:
            for child in node.named_children:
                self.walk(child)
        elif node.type in {"break_statement", "continue_statement"}:
            for saved in self.jumps:  # it may leave any of the loops around it
                saved.append(copy.deepcopy(self.env))
        elif node.type in {"local_class_declaration", "class_declaration"}:
            self.captured_writes(node)
        elif node.type in {"line_comment", "block_comment", "empty_statement"}:
            return
        elif self._spans_target(node):
            self.uncertain = True  # unsupported construct around the sink: fail open
            for child in node.named_children:
                self.walk(child)

    def _leaf(self, node: Any) -> None:
        if node.type == "local_variable_declaration":
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    if self.frames:
                        self.frames[-1].locals.add(self.text(decl.child_by_field_name("name")))
                    value = decl.child_by_field_name("value")
                    written = self.text(node.child_by_field_name("type"))
                    array = "[" in written or decl.child_by_field_name("dimensions") is not None
                    self.share_widened(value, array or written == "var")
                    result = self.eval(value) if value else CLEAN
                    if value is not None and value.type == "identifier":
                        self.forget_fields(value)  # two names for one object from here on
                        result = self.eval(value)
                    name = self.text(decl.child_by_field_name("name"))
                    self.env[name] = result
                    if value is not None and value.type != "identifier":  # an alias is tracked itself
                        self.views(name, value)
        elif node.type == "return_statement":
            value = self.eval(node.named_children[0]) if node.named_children else CLEAN
            if self.frames:
                self.frames[-1].returns.append(value)
                self.frames[-1].exits.append(self.shared_state(self.frames[-1].own_object))
        else:
            for child in node.named_children:
                self.eval(child)
        if self._spans_target(node):
            self._record_sink(node)

    def _branch(self, node: Any) -> dict[str, Val]:
        saved = self.env
        self.env = copy.deepcopy(saved)
        self.walk(node)
        out, self.env = self.env, saved
        return out

    def _merge(self, *envs: dict[str, Val]) -> None:
        merged: dict[str, Val] = {}
        for env in envs:
            for k, v in env.items():
                merged[k] = join(merged[k], v) if k in merged else v
        for k in merged:
            if k.startswith("static:") and any(k not in env for env in envs):
                merged[k] = join(merged[k], UNKNOWN)  # not written on every path
        self.env = merged

    def _s_if_statement(self, node: Any) -> None:
        cond = self.eval(node.child_by_field_name("condition"))
        yes, no = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if cond.const is True:
            self.walk(yes)
        elif cond.const is False:
            self.walk(no)
        else:
            a = self._branch(yes)
            b = self._branch(no) if no is not None else self.env
            self._merge(a, b)

    def _loop(self, body: Any, bind: tuple[str, Val] | None = None) -> None:
        pre = self.env
        self.env = copy.deepcopy(pre)
        jumps: list[dict[str, Val]] = []
        self.jumps.append(jumps)
        for _ in range(2):  # second pass lets loop-carried taint settle
            if bind:
                self.env[bind[0]] = bind[1]
                if self.frames:
                    self.frames[-1].locals.add(bind[0])
            self.walk(body)
            self._merge(self.env, *jumps)
        self.jumps.pop()
        self._merge(pre, self.env)

    def _s_enhanced_for_statement(self, node: Any) -> None:
        source = self.eval(node.child_by_field_name("value")).flat()
        name = self.text(node.child_by_field_name("name"))
        self._loop(node.child_by_field_name("body"), (name, source))
        self.views(name, node.child_by_field_name("value"))

    def _s_for_statement(self, node: Any) -> None:
        for init in node.children_by_field_name("init"):
            self._leaf(init) if init.type == "local_variable_declaration" else self.eval(init)
        self._loop(node.child_by_field_name("body"))

    def _s_while_statement(self, node: Any) -> None:
        cond = self.eval(node.child_by_field_name("condition"))
        if cond.const is not False:
            self._loop(node.child_by_field_name("body"))

    def _s_do_statement(self, node: Any) -> None:
        self.walk(node.child_by_field_name("body"))
        self._loop(node.child_by_field_name("body"))

    def _s_try_statement(self, node: Any) -> None:
        pre = copy.deepcopy(self.env)
        self.walk(node.child_by_field_name("body"))
        after_try = self.env
        outs = [after_try]
        for clause in node.named_children:
            if clause.type == "catch_clause":
                self._merge(pre, after_try)
                for part in clause.named_children:
                    if part.type == "catch_formal_parameter" and self.frames:
                        self.frames[-1].locals.add(self.text(part.child_by_field_name("name")))
                outs.append(self._branch(clause.child_by_field_name("body")))
        self._merge(*outs)
        for clause in node.named_children:
            if clause.type == "finally_clause":
                for child in clause.named_children:
                    self.walk(child)

    def _s_try_with_resources_statement(self, node: Any) -> None:
        resources = node.child_by_field_name("resources")
        for res in resources.named_children if resources is not None else []:
            name, value = res.child_by_field_name("name"), res.child_by_field_name("value")
            if name is not None:
                self.env[self.text(name)] = self.eval(value)
        self._s_try_statement(node)

    def _s_labeled_statement(self, node: Any) -> None:
        for child in node.named_children[1:]:
            self.walk(child)

    def _s_synchronized_statement(self, node: Any) -> None:
        self.walk(node.child_by_field_name("body"))

    def _s_switch_expression(self, node: Any) -> None:
        target = self.eval(node.child_by_field_name("condition"))
        groups = [
            g
            for g in node.child_by_field_name("body").named_children
            if g.type in {"switch_block_statement_group", "switch_rule"}
        ]
        start = self._matching_group(groups, target.const)
        if start is None:
            self._merge(*[self._branch_group(groups, i) for i in range(len(groups))] or [self.env])
        else:
            self._run_group(groups, start)

    _s_switch_statement = _s_switch_expression

    def _matching_group(self, groups: list[Any], value: Any) -> int | None:
        if value is NO_CONST:
            return None
        default = None
        for i, g in enumerate(groups):
            for label in (c for c in g.named_children if c.type == "switch_label"):
                if not label.named_children:
                    default = i
                    continue
                for expr in label.named_children:
                    if self.eval(expr).const == value:
                        return i
        return default if default is not None else len(groups)

    def _run_group(self, groups: list[Any], start: int) -> None:
        for g in groups[start:]:
            for stmt in (c for c in g.named_children if c.type != "switch_label"):
                if stmt.type == "break_statement":
                    return
                self.walk(stmt)
            if g.type == "switch_rule":
                return

    def _branch_group(self, groups: list[Any], start: int) -> dict[str, Val]:
        saved = self.env
        self.env = copy.deepcopy(saved)
        self._run_group(groups, start)
        out, self.env = self.env, saved
        return out


__all__ = ["StmtMixin"]
