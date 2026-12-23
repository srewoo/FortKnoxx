"""Simple statements and assignment (``var``/``const`` are in ``go_decl``)."""

from __future__ import annotations

from typing import Any

from .go_nodes import expressions, field, named, root_name, text, walk
from .go_values import UNKNOWN, Val, join, mix
from .values import Taint


class StmtMixin:
    def run_stmts(self, nodes: list[Any]) -> bool:
        """Execute in order; ``False`` when control cannot fall through."""
        return all(self.run_stmt(n) for n in nodes)

    def run_stmt(self, node: Any) -> bool:
        handler = getattr(self, "_s_" + node.type, None)
        if handler is None:
            self.uncertain = True  # unmodelled statement: fail open
            return True
        return handler(node)

    def _s_statement_list(self, node: Any) -> bool:
        return self.run_stmts(named(node))

    def _s_block(self, node: Any) -> bool:
        self.env.push()
        ok = self.run_stmts(named(node))
        self.env.pop()
        return ok

    def _s_empty_statement(self, node: Any) -> bool:
        return True

    _s_comment = _s_type_declaration = _s_fallthrough_statement = _s_empty_statement

    def _s_expression_statement(self, node: Any) -> bool:
        self.eval_all(named(node))
        return True

    def _s_go_statement(self, node: Any) -> bool:
        """The call may run after later writes to anything it holds a reference to."""
        self.eval_all(named(node))
        if self.in_target(node) and any(
            (held := self.env.lookup(text(n))) is not None and held.cell is not None
            for n in walk(node)
            if n.type == "identifier"
        ):
            self.uncertain = True
        return True

    _s_defer_statement = _s_go_statement

    def _s_send_statement(self, node: Any) -> bool:
        for value in self.eval_all(named(node)):
            self.escapes(value)
        return True

    def escapes(self, val: Val) -> None:
        """A reference others can now reach may change at any time."""
        if val.cell is not None:
            val.cell.add(Taint.UNKNOWN)

    def _s_break_statement(self, node: Any) -> bool:
        if self.breaks:
            self.breaks[-1].append(self.env.fork())
        return False

    def _s_continue_statement(self, node: Any) -> bool:
        if self.continues:
            self.continues[-1].append(self.env.fork())
        return False

    def _s_return_statement(self, node: Any) -> bool:
        items = named(node)
        if items:
            values = self.values_of(items[0])
            if len(values) == 1 and values[0].elems:
                values = list(values[0].elems)
        else:
            values = [self.env.lookup(n) or UNKNOWN for n in self.result_names]
        self.returns.append(values)
        return False

    # ------------------------------------------------------------ binding
    def bound(self, name: str, val: Val) -> Val:
        """Variables whose address escapes are never provably clean."""
        if name in self.hazard.pinned and val.kind != "request":
            return join(val, UNKNOWN)
        return val

    def declare(self, name: str, val: Val) -> None:
        self.env.declare(name, self.bound(name, val))

    def assign_name(self, name: str, val: Val) -> None:
        self.env.set(name, self.bound(name, val))

    def _unpack(self, targets: list[Any], source: Any) -> list[Val]:
        values = self.values_of(source)
        if len(values) == len(targets):
            return values
        if len(values) == 1:
            single = values[0]
            if single.elems and len(single.elems) == len(targets):
                return list(single.elems)
            return [single] * len(targets)
        return [UNKNOWN] * len(targets)

    def _s_short_var_declaration(self, node: Any) -> bool:
        targets = expressions(field(node, "left"))
        for target, val in zip(targets, self._unpack(targets, field(node, "right")), strict=True):
            name = text(target)
            if self.starts_in_target(node):
                self.flagged.append((name, val.level()))
            if self.env.declared_here(name):
                self.assign_name(name, val)
            else:
                self.declare(name, val)
        return True

    def _s_assignment_statement(self, node: Any) -> bool:
        targets = expressions(field(node, "left"))
        op = text(field(node, "operator")) or "="
        if op == "=":
            for target, val in zip(targets, self._unpack(targets, field(node, "right")), strict=True):
                self.store(target, val)
            return True
        value = mix(self.values_of(field(node, "right")))
        current = self.eval(targets[0])
        if op == "+=":
            self.store(targets[0], self.concat(current, value))
        else:
            self.store(targets[0], mix([current, value]))
        return True

    def store(self, target: Any, val: Val) -> None:
        if target.type == "identifier":
            if text(target) == "_":
                return
            if self.env.lookup(text(target)) is None:
                self.escapes(val)  # package-level variable
            self.assign_name(text(target), val)
            return
        self.eval(target)
        name = root_name(target)
        current = self.env.lookup(name) if name else None
        if current is None or current.level() != Taint.CLEAN:
            self.escapes(val)  # stored somewhere we do not fully see
        if current is None or current.kind == "request":
            return
        incoming = val.stored()
        if target.type == "index_expression":
            incoming = Taint(max(incoming, self.eval(field(target, "index")).stored()))
        if current.cell is None:
            self.env.set(name, join(current, Val(taint=incoming)))
            return
        current.cell.add(incoming)
        if val.cell is not None:
            current.cell.union(val.cell)

    def _s_inc_statement(self, node: Any) -> bool:
        target = named(node)[0]
        current = self.eval(target)
        self.store(target, Val(taint=current.level()))
        return True

    _s_dec_statement = _s_inc_statement
