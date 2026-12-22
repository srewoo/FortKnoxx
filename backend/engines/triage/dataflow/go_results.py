"""What a call returns and changes: sources, sanitizers and unknown callees."""

from __future__ import annotations

from typing import Any

from . import go_model as gm
from .go_nodes import field, root_name
from .go_values import CLEAN, Cell, Val, doubtful, fresh, join, mix
from .values import NO_CONST, Taint

_BUILDER_WRITES = frozenset({"WriteString", "Write", "WriteByte", "WriteRune"})
_BUILDER_READS = frozenset({"String", "Bytes", "Len", "Cap", "Grow", "Reset"})


class ResultMixin:
    family: str

    # ------------------------------------------------------------- results
    def _opaque(self, arg_nodes: list[Any], args: list[Val]) -> Val:
        """Unknown callee: it may mutate anything it can reach."""
        for node, val in zip(arg_nodes, args, strict=False):
            if val.cell is not None and val.kind != "request":
                val.cell.add(Taint.UNKNOWN)
            self._pointer_written(node, Taint.UNKNOWN)
        return fresh(Taint.UNKNOWN)

    def _pointer_written(self, node: Any, taint: Taint) -> None:
        if node.type != "unary_expression" or node.children[0].type != "&":
            return
        name = root_name(node)
        current = self.env.lookup(name) if name else None
        if current is not None:
            self.env.set(name, join(current, Val(taint=taint)))

    def _bind(self, recv: Val | None, arg_nodes: list[Any], args: list[Val]) -> Val:
        feed = [*args, *([recv] if recv is not None else [])]
        dirty = any(v.kind == "request" or v.level() == Taint.TAINTED for v in feed)
        taint = Taint.TAINTED if dirty else Taint.UNKNOWN
        for node, val in zip(arg_nodes, args, strict=False):
            if val.cell is not None and val.kind != "request":
                val.cell.add(taint)
            self._pointer_written(node, taint)
        return fresh(taint)

    def _local_or_builtin(self, node: Any, name: str, arg_nodes: list[Any], args: list[Val]) -> Val:
        if self.env.lookup(name) is not None or name in self.declared_funcs:
            return self.helper_call(node, name, args) or self._opaque(arg_nodes, args)
        if name in gm.NUMERIC_TYPES or name in {"len", "cap"}:
            return Val(const=NO_CONST)
        if name == "string":
            return mix(args)
        if name in {"make", "new"}:
            return fresh()
        if name == "append":
            return self._append(args)
        if name == "copy" and len(args) == 2:
            if args[0].cell is not None:
                args[0].cell.add(args[1].stored())
            return CLEAN
        if name in gm.BUILTINS:
            return CLEAN
        return self.helper_call(node, name, args) or self._opaque(arg_nodes, args)

    def _append(self, args: list[Val]) -> Val:
        cell = args[0].cell if args and args[0].cell is not None else Cell()
        for val in args:
            cell.add(val.stored())
            if val.cell is not None:
                cell = cell.union(val.cell)
        return Val(cell=cell)

    def _package_call(self, node: Any, qualified: str, arg_nodes: list[Any], args: list[Val]) -> Val:
        package, name = qualified.rsplit(".", 1)
        if qualified in gm.SOURCE_FUNCS:
            return fresh(Taint.TAINTED)
        if qualified in gm.COERCIONS:
            error = mix(args)
            failed = Val(taint=error.underlying())
            return Val(taint=failed.taint, elems=(Val(kind="scalar"), failed))
        if qualified in gm.SANITIZERS.get(self.family, ()):
            return self._sanitize(qualified, args)
        if qualified == "path/filepath.Join" and self.family == "path_traversal":
            return self._join_path(args)
        if qualified in gm.BIND_FUNCS:
            return self._bind(None, arg_nodes, args)
        if qualified.startswith("fmt.Fprint"):
            return self._fprint(arg_nodes, args)
        if qualified in gm.PASSTHROUGH_FUNCS or package in gm.PASSTHROUGH_PACKAGES:
            return self._passthrough(qualified, name, args)
        if qualified in gm.PURE_FUNCS or package in gm.PURE_PACKAGES:
            return fresh(Taint.UNKNOWN)
        return self.helper_call(node, qualified, args) or self._opaque(arg_nodes, args)

    def _sanitize(self, qualified: str, args: list[Val]) -> Val:
        inner = mix(args)
        raw = inner.underlying()
        if qualified in gm.HTML_ESCAPERS and self.risky_html:
            return doubtful(raw)
        if self.family == "path_traversal":
            return Val(raw=raw, base_only=True)
        if self.family == "open_redirect" and self.open_host:
            return doubtful(raw)
        if self.family == "ssrf":
            return Val(taint=inner.taint, raw=raw, escaped=True)
        return Val(raw=raw)

    def _join_path(self, args: list[Val]) -> Val:
        if args and args[-1].base_only:
            head = mix(args[:-1])
            return Val(taint=head.taint, raw=args[-1].underlying(), base_only=True)
        out = mix(args)
        return Val(out.taint, raw=out.raw)

    def _passthrough(self, qualified: str, name: str, args: list[Val]) -> Val:
        out = mix(args)
        if name in gm.DESANITIZERS:
            return out.desanitized()
        if qualified in {"net/url.QueryEscape"} and self.family == "ssrf":
            return Val(out.taint, raw=out.raw, escaped=True)
        if qualified == "fmt.Sprintf":
            return Val(out.taint, raw=out.raw)
        cell = Cell()
        for val in args:
            if val.cell is not None:
                cell = cell.union(val.cell)
        kind = "request" if any(v.kind == "request" for v in args) else None
        return Val(out.taint, kind=kind, cell=cell, raw=out.raw, escaped=out.escaped)

    def _fprint(self, arg_nodes: list[Any], args: list[Val]) -> Val:
        if args:
            target, written = args[0], mix(args[1:])
            if target.cell is not None and target.kind != "writer":
                target.cell.add(written.stored())
        return fresh(Taint.UNKNOWN)

    def _method_call(self, fn: Any, recv: Val, method: str, arg_nodes: list[Any], args: list[Val]) -> Val:
        if method in gm.BIND_METHODS:
            return self._bind(recv, arg_nodes, args)
        if recv.kind == "scalar":
            return Val(const=NO_CONST)  # method of a parsed number/uuid
        if recv.kind == "request":
            if method in gm.NEUTRAL_REQUEST_METHODS:
                return self._opaque(arg_nodes, args)
            return fresh(Taint.TAINTED)
        if recv.kind == "builder" and method in _BUILDER_WRITES | _BUILDER_READS:
            if method in _BUILDER_WRITES and recv.cell is not None:
                recv.cell.add(mix(args).stored())
                return CLEAN
            return fresh(recv.level())
        level = recv.level()
        self._opaque(arg_nodes, args)
        self._receiver_written(fn, args)
        return fresh(Taint.TAINTED) if level == Taint.TAINTED else fresh(Taint.UNKNOWN)

    def _receiver_written(self, fn: Any, args: list[Val]) -> None:
        """A method may store its arguments (or anything else) in its receiver."""
        name = root_name(field(fn, "operand"))
        current = self.env.lookup(name) if name else None
        if current is None or current.kind == "request" or current.level() == Taint.TAINTED:
            return
        stored = Taint(max([Taint.UNKNOWN, *(a.stored() for a in args)]))
        if current.cell is not None:
            current.cell.add(stored)
        else:
            self.env.set(name, join(current, Val(taint=stored)))
