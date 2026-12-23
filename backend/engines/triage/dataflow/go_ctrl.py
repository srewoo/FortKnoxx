"""Control flow: branches fork the environment and join; loops run to a fixed point."""

from __future__ import annotations

from typing import Any

from .go_nodes import defines, expressions, field, named, text
from .go_scope import Env, merge, written_names
from .go_values import TAINTED, UNKNOWN, Val, widened
from .values import Taint

_CASES = frozenset({"expression_case", "type_case", "default_case", "communication_case"})


def _case_body(case: Any) -> list[Any]:
    return [
        c
        for i, c in enumerate(case.children)
        if c.is_named and c.type != "comment" and case.field_name_for_child(i) is None
    ]


class CtrlMixin:
    env: Env

    def mark_dead(self, node: Any) -> None:
        if node is None:
            return
        self.dead_ranges.append((node.start_byte, node.end_byte))
        if self.in_target(node):
            self.dead_hit = True

    def _s_if_statement(self, node: Any) -> bool:
        self.env.push()
        init = field(node, "initializer")
        if init is not None:
            self.run_stmt(init)
        known = self.eval(field(node, "condition")).const
        body, alt = field(node, "consequence"), field(node, "alternative")
        if known is True:
            self.mark_dead(alt)
            ok = self.run_stmt(body)
        elif known is False:
            self.mark_dead(body)
            ok = self.run_stmt(alt) if alt is not None else True
        else:
            ok = self._fork_join([body, alt])
        self.env.pop()
        return ok

    def _fork_join(self, branches: list[Any]) -> bool:
        base, live = self.env, []
        for branch in branches:
            self.env = base.fork()
            if branch is None or self.run_stmt(branch):
                live.append(self.env)
        self.env = merge(live, len(base.scopes)) if live else base
        return bool(live)

    # ------------------------------------------------------------ loops
    def _s_for_statement(self, node: Any) -> bool:
        body = field(node, "body")
        head = next((c for c in named(node) if c.type != "block"), None)
        clause = head if head is not None and head.type == "for_clause" else None
        ranged = head if head is not None and head.type == "range_clause" else None
        self.env.push()
        source = self.eval(field(ranged, "right")) if ranged is not None else None
        if clause is not None and field(clause, "initializer") is not None:
            self.run_stmt(field(clause, "initializer"))
        condition = field(clause, "condition") if clause is not None else None
        if clause is None and ranged is None:
            condition = head
        if condition is not None and self.eval(condition).const is False:
            self.mark_dead(body)
        else:
            if not self._loop_body(body, clause, ranged, source):
                for name in written_names(body) | (written_names(clause) if clause is not None else set()):
                    current = self.env.lookup(name)
                    if current is not None:
                        self.env.set(name, widened(current))
                self._loop_body(body, clause, ranged, source)
        self.env.pop()
        return True

    def _state(self) -> dict[str, tuple]:
        found = {}
        for name in self.env.names():
            v = self.env.lookup(name)
            if v is not None:
                found[name] = (v.level(), v.raw, repr(v.const), v.kind, v.base_only, v.escaped)
        return found

    def _loop_body(self, body: Any, clause: Any, ranged: Any, source: Val | None) -> bool:
        """Repeat until another round changes nothing; False if that takes too long.

        Taint only rises and a changing constant is forgotten, so this settles
        quickly, and the last round has seen everything any round can store.
        """
        depth = len(self.env.scopes)
        for _ in range(6):
            start = self._state()
            before = self.env.fork()
            self.breaks.append([])
            self.continues.append([])
            self.env.push()
            if ranged is not None:
                self._bind_range(ranged, source)
            ok = self.run_stmt(body)
            self.env.pop()
            # ``continue`` runs the update clause too, and never sees names of the body.
            rounds = [*([self.env] if ok else []), *self.continues.pop()]
            if rounds:
                self.env = merge(rounds, depth)
                if clause is not None and field(clause, "update") is not None:
                    self.run_stmt(field(clause, "update"))
                rounds = [self.env]
            self.env = merge([before, *rounds, *self.breaks.pop()], depth)
            if self._state() == start:
                return True
        return False

    def _bind_range(self, clause: Any, source: Val) -> None:
        if source.kind == "request":
            item = TAINTED
        else:
            item = Val(taint=source.level(), cell=source.cell, raw=source.raw)
        for target in expressions(field(clause, "left")):
            if defines(clause):
                self.declare(text(target), item)
            else:
                self.store(target, item)

    # ------------------------------------------------------------ switch / select
    def _s_expression_switch_statement(self, node: Any) -> bool:
        self.env.push()
        init = field(node, "initializer")
        if init is not None:
            self.run_stmt(init)
        self.eval(field(node, "value"))
        ok = self._cases(node, None, None)
        self.env.pop()
        return ok

    def _s_type_switch_statement(self, node: Any) -> bool:
        self.env.push()
        init = field(node, "initializer")
        if init is not None:
            self.run_stmt(init)
        value = self.eval(field(node, "value"))
        alias = expressions(field(node, "alias"))
        ok = self._cases(node, text(alias[0]) if alias else None, value)
        self.env.pop()
        return ok

    def _s_select_statement(self, node: Any) -> bool:
        self.env.push()
        ok = self._cases(node, None, None, exhaustive=True)
        self.env.pop()
        return ok

    def _cases(self, node: Any, alias: str | None, value: Val | None, exhaustive: bool = False) -> bool:
        base, live, carry = self.env, [], None
        depth = len(base.scopes)
        self.breaks.append([])
        for case in (c for c in named(node) if c.type in _CASES):
            exhaustive = exhaustive or case.type == "default_case"
            self.env = base.fork() if carry is None else merge([base.fork(), carry], depth)
            self.env.push()
            self._case_head(case, alias, value)
            body = _case_body(case)
            ok = self.run_stmts(body)
            self.env.pop()
            falls = bool(body) and body[-1].type == "fallthrough_statement"
            carry = self.env if falls and ok else None
            if ok and not falls:
                live.append(self.env)
        live += self.breaks.pop()
        if not exhaustive:
            live.append(base)
        self.env = merge(live, depth) if live else base
        return bool(live)

    def _case_head(self, case: Any, alias: str | None, value: Val | None) -> None:
        if case.type == "expression_case":
            self.eval(field(case, "value"))
        elif alias is not None and value is not None:
            self.declare(alias, value)
        comm = field(case, "communication")
        if comm is None:
            return
        if comm.type != "receive_statement":
            self.run_stmt(comm)
            return
        self.eval(field(comm, "right"))
        for target in expressions(field(comm, "left")):
            if defines(comm):
                self.declare(text(target), UNKNOWN)
            else:
                self.store(target, Val(taint=Taint.UNKNOWN))
