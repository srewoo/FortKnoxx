"""What a callee really is, and which names a nested scope can change behind our back."""

from __future__ import annotations

from typing import Any

from . import python_model as pm
from .python_module import scope_of, targets, text, walk

_READ_ONLY_METHODS = (pm.PASSTHROUGH | pm.SAFE_RESULT_METHODS) - pm.MUTATORS - {"pop", "popitem", "next"}
_NESTED = {"function_definition", "lambda"}
_STORES = {"assignment", "augmented_assignment", "delete_statement"}
# Bare names that mean the builtin when nothing in the file rebinds them.
BUILTINS = frozenset(
    "str repr bytes bytearray list tuple set frozenset sorted reversed enumerate zip min max next iter".split()
)


def canonical(names: list[str], imports: dict[str, str], shadowed: Any) -> str:
    """The import-resolved spelling of a callee; ``""`` when a local name hides it."""
    if not names:
        return ""
    head = names[0].split(".")[0]
    if head in imports:
        return names[-1]
    return "" if head in shadowed else names[0]


def module_definitions(root: Any) -> set[str]:
    """Names the module itself defines or assigns (imports excluded)."""
    found = scope_of(root).bindings
    return {n for n, binds in found.items() if not all(b.kind in {"import", "from"} for b in binds)}


def _root_name(node: Any) -> str | None:
    while node is not None and node.type in {"attribute", "subscript", "call"}:
        node = node.child_by_field_name(
            {"attribute": "object", "subscript": "value", "call": "function"}[node.type]
        )
    return text(node) if node is not None and node.type == "identifier" else None


def _own_names(scope: Any) -> set[str]:
    """Parameters and plain local assignments of a nested function."""
    out: set[str] = set()
    params = scope.child_by_field_name("parameters")
    for param in params.named_children if params is not None else []:
        ident = param.child_by_field_name("name")
        out.update(targets(ident if ident is not None else param))
    declared: set[str] = set()
    for node in walk(scope.child_by_field_name("body")):
        if node.type in {"global_statement", "nonlocal_statement"}:
            declared.update(text(c) for c in node.named_children)
        elif node.type in {"assignment", "for_statement"}:
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                out.add(text(left))
    return out - declared


def _writes(node: Any) -> tuple[set[str], set[str]]:
    """``(names written for sure, names merely handed to a call)`` by one node."""
    if node.type in {"global_statement", "nonlocal_statement"}:
        return {text(c) for c in node.named_children}, set()
    if node.type in _STORES:
        left = node.child_by_field_name("left")
        stored = [left] if left is not None else list(node.named_children)
        return {_root_name(n) for n in stored if n.type in {"attribute", "subscript"}} - {None}, set()
    if node.type != "call":
        return set(), set()
    fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
    written = set()
    if fn.type == "attribute" and text(fn.child_by_field_name("attribute")) not in _READ_ONLY_METHODS:
        written = {_root_name(fn.child_by_field_name("object"))} - {None}
    # Also ``f(target=x)`` and ``f([x])``: the callee gets the same object.
    return written, set(_reads(args)) if args is not None else set()


def _reads(node: Any):
    """Names read under ``node``; attribute and keyword names are not variables."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "identifier":
            yield text(cur)
        elif cur.type == "attribute":
            stack.append(cur.child_by_field_name("object"))
        elif cur.type == "keyword_argument":
            stack.append(cur.child_by_field_name("value"))
        else:
            stack.extend(cur.named_children)


def body_writes(node: Any) -> tuple[set[str], set[str]]:
    """``(written, handed to a call)`` anywhere under ``node``."""
    written: set[str] = set()
    handed: set[str] = set()
    for inner in walk(node):
        sure, maybe = _writes(inner)
        written |= sure
        handed |= maybe
    return written, handed


def nested_writes(node: Any) -> tuple[set[str], set[str]]:
    """Enclosing names that functions and lambdas under ``node`` may change."""
    written: set[str] = set()
    handed: set[str] = set()
    for scope in (n for n in walk(node) if n.type in _NESTED):
        own = _own_names(scope)
        sure, maybe = body_writes(scope.child_by_field_name("body"))
        written |= sure - own
        if sure or maybe:
            # It writes through something: ``p = parts`` or a default may make that ours.
            params = scope.child_by_field_name("parameters")
            maybe |= set(_reads(scope.child_by_field_name("body")))
            maybe |= set(_reads(params)) if params is not None else set()
        handed |= maybe - own
    return written, handed


def comprehension_writes(node: Any) -> tuple[set[str], set[str]]:
    """``(names it may change, names whose elements it may change through its loop variable)``."""
    loop_vars: set[str] = set()
    for clause in (n for n in walk(node) if n.type == "for_in_clause"):
        loop_vars.update(targets(clause.child_by_field_name("left")))
    written, handed = body_writes(node)
    if written:
        return set(_reads(node)), set()
    return handed - loop_vars, set(_reads(node)) if handed & loop_vars else set()


_HOLDERS = frozenset(
    "list tuple set dictionary pair expression_list list_splat parenthesized_expression "
    "conditional_expression boolean_operator return_statement yield".split()
)


def augmented_names(node: Any) -> set[str]:
    """Plain names that are the target of ``+=`` and friends under ``node``."""
    lefts = (n.child_by_field_name("left") for n in walk(node) if n.type == "augmented_assignment")
    return {text(left) for left in lefts if left.type == "identifier"}


def _handed_back(expr: Any) -> set[str]:
    """Names whose object, or an object inside it, ``expr`` gives to the caller."""
    if expr.type == "identifier":
        return {text(expr)}
    if expr.type == "named_expression":
        return _handed_back(expr.child_by_field_name("value"))
    if expr.type == "subscript":
        return _handed_back(expr.child_by_field_name("value"))
    if expr.type not in _HOLDERS:
        return set()
    return {name for child in expr.named_children for name in _handed_back(child)}


def _result_used(fn: Any) -> bool:
    """False only when every mention of ``fn`` is a call whose result is thrown away."""
    if fn.parent.type == "decorated_definition":
        return True
    own = fn.child_by_field_name("name")
    scope = fn.parent
    while scope.parent is not None and scope.type != "function_definition":
        scope = scope.parent
    for node in walk(scope):
        if node.type != "identifier" or text(node) != text(own) or node.start_byte == own.start_byte:
            continue
        call = node.parent
        dropped = call.type == "call" and call.parent.type == "expression_statement"
        if not (dropped and call.child_by_field_name("function").start_byte == node.start_byte):
            return True
    return False


def _through_locals(fn: Any, given: set[str]) -> set[str]:
    """``given`` plus what a local or a parameter default among them was bound to."""
    binds = [
        (n.child_by_field_name(target), n.child_by_field_name(value))
        for kinds, target, value in (
            (("assignment",), "left", "right"),
            (("default_parameter", "typed_default_parameter"), "name", "value"),
        )
        for n in walk(fn)
        if n.type in kinds
    ]
    while True:
        more = {
            name
            for left, right in binds
            if right is not None and left.type == "identifier" and text(left) in given
            for name in _handed_back(right)
        }
        if more <= given:
            return given
        given = given | more


def returned_names(node: Any) -> set[str]:
    """Enclosing names that functions and lambdas under ``node`` hand to their callers."""
    out: set[str] = set()
    for scope in (n for n in walk(node) if n.type in _NESTED):
        body = scope.child_by_field_name("body")
        if scope.type == "lambda":
            given = _handed_back(body)
        elif _result_used(scope):
            returns = (n for n in walk(body) if n.type in {"return_statement", "yield"})
            given = _through_locals(scope, {name for n in returns for name in _handed_back(n)})
        else:
            continue
        out |= given - _own_names(scope)
    return out
