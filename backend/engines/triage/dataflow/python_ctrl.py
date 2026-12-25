"""Control-flow statements for the Python dataflow verifier.

Branches fork a deep copy of the environment and are merged with ``join``;
loops and ``try`` blocks widen every variable they can assign to UNKNOWN
(no fixpoint is attempted), so a refutation can never rest on a loop- or
exception-carried value we did not model.
"""

from __future__ import annotations

import copy
from typing import Any

from .python_env import Env, assigned_names, join_envs, widen
from .python_expr import truth
from .values import UNKNOWN, Val


class CtrlMixin:
    env: Env
    dead_hit: bool

    def _s_if_statement(self, node: Any) -> bool:
        alts = list(node.children_by_field_name("alternative"))
        return self._branch(
            node.child_by_field_name("condition"), node.child_by_field_name("consequence"), alts
        )

    def _branch(self, cond_node: Any, body: Any, alts: list[Any]) -> bool:
        known = truth(self.eval(cond_node))
        if known is False:
            self._mark_dead(body)
            return self._else(alts)
        if known is True:
            for alt in alts:
                self._mark_dead(alt)
            return self.run_block(body)
        pre = self.env
        self.env = copy.deepcopy(pre)
        then_ok = self.run_block(body)
        then_env = self.env
        self.env = copy.deepcopy(pre)
        else_ok = self._else(alts)
        else_env = self.env
        if then_ok and else_ok:
            self.env = join_envs(then_env, else_env)
        elif then_ok:
            self.env = then_env
        return then_ok or else_ok

    def _else(self, alts: list[Any]) -> bool:
        if not alts:
            return True
        head = alts[0]
        if head.type == "elif_clause":
            return self._branch(
                head.child_by_field_name("condition"), head.child_by_field_name("consequence"), alts[1:]
            )
        return self.run_block(head.child_by_field_name("body"))

    def _loop(self, node: Any, target: Any = None, source: Val | None = None) -> bool:
        body = node.child_by_field_name("body")
        names = assigned_names(body, self.text)
        if target is not None:
            names -= assigned_names(node.child_by_field_name("left"), self.text)
        self.env = widen(self.env, names)
        if target is not None and source is not None:
            item = source.flat() if source.container is not None else source.edited()
            self.bind(target, item)  # rebound at every iteration head
        before = copy.deepcopy(self.env)
        self.run_block(body)
        self.env = join_envs(before, self.env)
        alt = node.child_by_field_name("alternative")
        if alt is not None:
            self.run_block(alt.child_by_field_name("body"))
        return True

    def _s_for_statement(self, node: Any) -> bool:
        right = node.child_by_field_name("right")
        source = self.eval(right)
        falls_through = self._loop(node, node.child_by_field_name("left"), source)
        self._share_with_loop(node, right, source)
        return falls_through

    def _s_while_statement(self, node: Any) -> bool:
        if truth(self.eval(node.child_by_field_name("condition"))) is False:
            self._mark_dead(node.child_by_field_name("body"))
            return True
        return self._loop(node)

    def _s_try_statement(self, node: Any) -> bool:
        body = node.child_by_field_name("body")
        handlers = [c for c in node.named_children if c.type in {"except_clause", "except_group_clause"}]
        else_c = next((c for c in node.named_children if c.type == "else_clause"), None)
        final_c = next((c for c in node.named_children if c.type == "finally_clause"), None)
        base = widen(copy.deepcopy(self.env), assigned_names(body, self.text))
        ok = self.run_block(body)
        outs: list[tuple[Env, bool]] = []
        if ok and else_c is not None:
            ok = self.run_block(else_c.child_by_field_name("body"))
        outs.append((self.env, ok))
        for h in handlers:
            self.env = copy.deepcopy(base)
            caught = h.child_by_field_name("value")
            for name in assigned_names(caught, self.text) if caught is not None else ():
                self.env[name] = UNKNOWN
            outs.append(
                (self.env, self.run_block(next((c for c in h.named_children if c.type == "block"), None)))
            )
        live = [e for e, ok_ in outs if ok_]
        self.env = live[0] if live else outs[0][0]
        for extra in live[1:]:
            self.env = join_envs(self.env, extra)
        if final_c is not None:
            ok_final = self.run_block(next((c for c in final_c.named_children if c.type == "block"), None))
            return bool(live) and ok_final
        return bool(live)

    def _s_with_statement(self, node: Any) -> bool:
        for item in node.named_children[0].named_children if node.named_children else []:
            value = item.child_by_field_name("value")
            if value is not None and value.type == "as_pattern":
                self.eval(value.named_children[0])
                for name in assigned_names(value, self.text):
                    self.env[name] = UNKNOWN
            elif value is not None:
                self.eval(value)
        self.run_block(node.child_by_field_name("body"))
        return True
