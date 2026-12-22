"""Evaluate project helpers with the caller's arguments, and hook into the flow."""

from __future__ import annotations

from typing import Any

from .python_call import Args
from .python_helpers import UNRESOLVED, Helper, Resolver
from .python_interp import HelperFlow, Unmodelled, function_scope
from .python_module import Binding, Module, Scope, scope_of, targets, text, walk
from .python_project import PyProject, is_literal
from .values import NO_CONST, TAINTED, UNKNOWN, Val, join, join_all

_MAX_DEPTH = 3
_MAX_CALLS = 100


def _parameters(fn: Any) -> list[tuple[str, Any, bool]]:
    """``(name, default node, positional)``; ``Unmodelled`` for *args/**kwargs."""
    out, positional = [], True
    params = fn.child_by_field_name("parameters")
    for param in params.named_children:
        kind = param.type
        if kind in {"keyword_separator", "positional_separator", "comment"}:
            positional = positional and kind != "keyword_separator"
            continue
        ident = param if kind == "identifier" else param.child_by_field_name("name")
        if kind == "typed_parameter":
            ident = param.named_children[0]
        if ident is None or ident.type != "identifier":
            raise Unmodelled("variadic or pattern parameter")
        out.append((text(ident), param.child_by_field_name("value"), positional))
    return out


def _parameter_names(fn: Any):
    """Every parameter's own name (not its annotation or default)."""
    for param in fn.child_by_field_name("parameters").named_children:
        ident = param.child_by_field_name("name")
        if ident is None:
            ident = (
                param if param.type == "identifier" or not param.named_children else param.named_children[0]
            )
        for name in targets(ident):
            yield name, param


class Calls:
    """One finding's helper evaluation: depth, cycle and call budgets."""

    def __init__(self, project: PyProject) -> None:
        self.project = project
        self.stack: set[tuple[str, int]] = set()
        self.budget = _MAX_CALLS

    def evaluate(self, helper: Helper, args: Args) -> Val | None:
        """Union of the helper's returns, or ``None`` when it cannot be modelled."""
        key = (str(helper.module.path), helper.node.start_byte)
        if key in self.stack or len(self.stack) >= _MAX_DEPTH or self.budget <= 0:
            return None
        self.budget -= 1
        self.stack.add(key)
        try:
            return self._run(helper, args)
        except (Unmodelled, RecursionError):
            return None
        finally:
            self.stack.discard(key)

    def _run(self, helper: Helper, args: Args) -> Val | None:
        node = helper.node
        if helper.module.dynamic or any(n.type == "yield" for n in walk(node)):
            return None
        resolver = Resolver(self.project, helper.module, function_scope(node))
        params = _parameters(node)
        for name, _, _ in params:  # a parameter shadows any module-level helper
            resolver.local.add(name, Binding("other", node, False))
        flow = HelperFlow(resolver, self.evaluate)
        bound = self._bind(flow, params, args)
        returns = flow.run(node.child_by_field_name("body"), bound)
        if any(v.kind == "request" for v in returns):
            return TAINTED
        if any(v.container is not None or v.fields is not None for v in returns):
            return None  # may alias an argument the caller later mutates
        if all(v.const is None for v in returns):
            return None  # a stub or procedure: its "result" proves nothing
        value = returns[0] if len(returns) == 1 else join_all(returns)
        # Never a constant: a helper's value must not prune the caller's branches.
        return Val(taint=value.taint, sanitized_for=value.sanitized_for, has_unknown=value.has_unknown)

    def _bind(self, flow: HelperFlow, params: list, args: Args) -> dict[str, Val]:
        positional = [name for name, _, ok in params if ok]
        if args.star or len(args.pos) > len(positional):
            raise Unmodelled("arguments do not match")
        bound = dict(zip(positional, args.pos, strict=False))
        names = {name for name, _, _ in params}
        for key, value in args.kw.items():
            if key in bound or key not in names:
                raise Unmodelled("arguments do not match")
            bound[key] = value
        for name, default, _ in params:
            if name not in bound:
                if not is_literal(default):
                    raise Unmodelled("missing argument or non-literal default")
                bound[name] = flow.eval(default)
        return {k: v if v.container is None else v.flat() for k, v in bound.items()}


class Session:
    """What ``PythonFlow`` asks when it meets a name it does not model."""

    def __init__(self, project: PyProject, module: Module) -> None:
        self.project = project
        self.module = module
        self.calls = Calls(project)
        self.resolver = Resolver(project, module)

    def enter(self, fn: Any) -> None:
        """Names bound by the analysed function and its outer functions."""
        local = Scope()
        while fn is not None:
            if fn.type == "function_definition":
                for name, found in scope_of(fn.child_by_field_name("body")).bindings.items():
                    for binding in found:
                        local.add(name, binding)
                for name, param in _parameter_names(fn):
                    local.add(name, Binding("other", param, False))
            fn = fn.parent
        self.resolver = Resolver(self.project, self.module, local)

    def constant(self, written: str) -> Val | None:
        return self.resolver.constant(written)

    def call(self, flow: Any, written: str, args: Args, node: Any) -> Val | None:
        """``None``: not project code, keep the built-in rules."""
        target = self.resolver.callee(written)
        if target is None:
            return None
        result = None if target is UNRESOLVED else self.calls.evaluate(target, args)
        if result is not None:
            return result
        self._forget(flow, node, args)
        return UNKNOWN

    def _forget(self, flow: Any, node: Any, args: Args) -> None:
        """An opaque helper may mutate or keep whatever it was handed."""
        flow._escape(args.every())
        arguments = node.child_by_field_name("arguments")
        for child in walk(arguments) if arguments is not None else ():
            name = text(child) if child.type == "identifier" else None
            held = flow.env.get(name) if name else None
            if held is None or (held.const is not NO_CONST and held.container is None):
                continue  # immutable literal
            flow.env[name] = join(held, UNKNOWN)
