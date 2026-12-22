"""Strict interpreter for the body of a project helper.

Only a side-effect free subset is accepted: local assignments, ``if``,
``return``, ``raise`` and pure calls. Anything else (loops, ``try``, ``with``,
attribute/item stores, unknown calls, closures, generators) raises
``Unmodelled`` and the whole call is unknown.
"""

from __future__ import annotations

from typing import Any

from . import python_model as pm
from .python_call import Args
from .python_flow import PythonFlow
from .python_helpers import UNRESOLVED, Helper, Resolver
from .python_module import scope_of, text, walk
from .values import CLEAN, TAINTED, UNKNOWN, Taint, Val

_EXPRESSIONS = frozenset(
    "identifier integer float true false none string concatenated_string parenthesized_expression "
    "binary_operator boolean_operator unary_operator not_operator comparison_operator await "
    "conditional_expression list tuple dictionary subscript slice attribute call".split()
)
_STATEMENTS = frozenset(
    "comment pass_statement expression_statement assert_statement return_statement "
    "raise_statement if_statement".split()
)
_BUILTINS = frozenset(
    "str repr bytes bytearray list tuple set frozenset sorted reversed min max enumerate zip".split()
)
# Methods that only read their receiver.
_READS = pm.PASSTHROUGH - pm.MUTATORS - {"pop", "popitem", "next", "iter"}


# Library functions trusted by their full dotted name (never a bare ``get``/``pop``).
_LIBRARY = (pm.TAINTED_CALLS | pm.COERCIONS).union(
    *pm.SANITIZERS.values(),
    {n for n in pm.PASSTHROUGH if "." in n},
    {"copy.copy", "copy.deepcopy", "pathlib.PurePath"},
)


class Unmodelled(Exception):
    """The helper uses something we cannot prove side-effect free."""


class HelperFlow(PythonFlow):
    def __init__(self, resolver: Resolver, evaluate: Any) -> None:  # no file-level indexing
        module = resolver.module
        self.src, self.root = module.source, module.root
        self.target_row = self.end_row = -1  # nothing inside a helper is a sink
        self.family = ""
        self.env, self.imports, self.pinned = {}, module.imports, set()
        self.sink_taints, self.uncertain, self.dead_hit = [], False, False
        self.resolver = resolver
        self.returns: list[Val] = []
        self.immutable: set[str] = set()  # locals that only ever hold strings
        self._evaluate = evaluate

    def run(self, body: Any, params: dict[str, Val]) -> list[Val]:
        self.env = dict(params)
        self.immutable = _string_locals(body) - params.keys()
        if self.run_block(body):
            self.returns.append(Val(const=None))
        return self.returns

    def run_stmt(self, node: Any) -> bool:
        if node.type not in _STATEMENTS:
            raise Unmodelled(node.type)
        return super().run_stmt(node)

    def eval(self, node: Any) -> Val:
        if node is None or node.type not in _EXPRESSIONS:
            raise Unmodelled(getattr(node, "type", "missing"))
        return super().eval(node)

    # ------------------------------------------------------------ statements
    def _s_expression_statement(self, node: Any) -> bool:
        for child in node.named_children:
            if child.type == "assignment":
                self._plain_assignment(child)
            elif child.type == "augmented_assignment":
                left = child.child_by_field_name("left")
                if left.type != "identifier" or text(left) not in self.immutable:
                    raise Unmodelled("in-place update may mutate a shared object")
                self._s_augmented_assignment(child)
            elif child.type != "comment" and not (child.type == "string" and child.parent == node):
                raise Unmodelled("expression statement with possible side effects")
        return True

    def _plain_assignment(self, node: Any) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left.type != "identifier":
            raise Unmodelled("store into an object")
        if right is None:
            return
        self.env[text(left)] = self.eval(right)

    def _s_return_statement(self, node: Any) -> bool:
        value = node.named_children[0] if node.named_children else None
        self.returns.append(self.eval(value) if value is not None else Val(const=None))
        return False

    def _s_raise_statement(self, node: Any) -> bool:
        for child in node.named_children:
            if child.type == "call":
                self._args(child.child_by_field_name("arguments"))
            elif child.type != "identifier":
                raise Unmodelled("raise")
        return False

    # ----------------------------------------------------------- expressions
    def _e_identifier(self, node: Any) -> Val:
        name = text(node)
        if name not in self.env:
            found = self.resolver.constant(name)
            if found is not None:
                return found
        return super()._e_identifier(node)

    def _e_attribute(self, node: Any) -> Val:
        written = self.dotted(node)
        head = (written or "").split(".")[0]
        if written and head not in self.env:
            if written in pm.TAINTED_NAMES:
                return TAINTED
            found = self.resolver.constant(written)
            if found is not None:
                return found
        base = self.eval(node.child_by_field_name("object"))
        if base.kind != "request":
            raise Unmodelled("attribute of an unmodelled object")
        return super()._e_attribute(node)

    def _e_subscript(self, node: Any) -> Val:
        value = super()._e_subscript(node)
        return UNKNOWN if value.sanitized_for else value  # slicing can undo escaping

    def _e_dictionary(self, node: Any) -> Val:
        for child in node.named_children:
            key = child.child_by_field_name("key") if child.type == "pair" else None
            if key is None or key.type != "string" or any(c.type == "interpolation" for c in key.children):
                raise Unmodelled("dictionary keys are not tracked")
        return super()._e_dictionary(node)

    def _e_call(self, node: Any) -> Val:
        fn = node.child_by_field_name("function")
        args = self._args(node.child_by_field_name("arguments"))
        if args.star:
            raise Unmodelled("splat or generator argument")
        written = self.dotted(fn)
        target = self.resolver.callee(written) if written else None
        if target is UNRESOLVED:
            raise Unmodelled("opaque project call")
        if isinstance(target, Helper):
            result = self._evaluate(target, args)
            if result is None:
                raise Unmodelled("nested helper")
            return result
        return self._external(fn, written, args)

    # ----------------------------------------------------------- pure calls
    def _external(self, fn: Any, written: str | None, args: Args) -> Val:
        head = (written or "").split(".")[0]
        bound = None if head in self.env else self.resolver.module.scope.bindings.get(head)
        if bound and all(b.kind in {"import", "from"} for b in bound):
            return self._library(self.names_of(fn), args)
        if fn.type == "identifier":
            name = text(fn)
            if bound or name in self.env or not (name in pm.COERCIONS or name in _BUILTINS):
                raise Unmodelled("unknown function")
            return self._call_result([name], name, None, args)
        return self._method(fn, args)

    def _library(self, names: list[str], args: Args) -> Val:
        """Judged by the import-resolved name only: an alias proves nothing."""
        full = names[-1] if names else ""
        if full not in _LIBRARY or full.split(".")[-1] in self.resolver.project.rebound:
            raise Unmodelled("unknown library call")
        return self._call_result([full], full.split(".")[-1], None, args)

    def _method(self, fn: Any, args: Args) -> Val:
        if fn.type != "attribute":
            raise Unmodelled("computed callee")
        recv = self.eval(fn.child_by_field_name("object"))
        last = text(fn.child_by_field_name("attribute"))
        if recv.kind == "request":
            if last not in pm.REQUEST_TAINTED_ATTRS:
                raise Unmodelled("request method")
            return TAINTED
        if last in pm.SAFE_RESULT_METHODS:
            return CLEAN if recv.taint != Taint.UNKNOWN else UNKNOWN
        if last not in _READS or last in self.resolver.project.rebound:
            raise Unmodelled("method may have side effects")
        if recv.sanitized_for and last not in {"format", "join"}:
            return UNKNOWN  # editing an escaped string can undo the escaping
        return self._passthrough(recv, last, args)


def _string_locals(body: Any) -> set[str]:
    """Names whose every plain assignment is a string literal (safe to ``+=``)."""
    strings: set[str] = set()
    others: set[str] = set()
    for node in walk(body):
        if node.type != "assignment":
            continue
        right = node.child_by_field_name("right")
        is_text = right is not None and right.type in {"string", "concatenated_string"}
        (strings if is_text else others).add(text(node.child_by_field_name("left")))
    return strings - others


def function_scope(node: Any):
    """Names a function body binds itself."""
    return scope_of(node.child_by_field_name("body"))
