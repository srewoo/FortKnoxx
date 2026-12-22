"""What a function parameter holds: request object, decorated input or unknown."""

from __future__ import annotations

from typing import Any

from . import js_model as jm
from .js_scope import Def, ScopeBase, walk
from .js_values import REQUEST
from .values import CLEAN, TAINTED, UNKNOWN, Val


def param_value(index: ScopeBase, spec: Def) -> Val:
    decorated = _decorated(index, spec.param)
    if decorated is not None:
        return decorated
    pattern = spec.param.child_by_field_name("pattern") or spec.param
    if pattern.type == "assignment_pattern":
        pattern = pattern.child_by_field_name("left")
    name = index.text(pattern) if pattern.type == "identifier" else None
    position = _handler_request_position(index, spec.fn)
    if position == spec.index or name in jm.REQUEST_PARAM_NAMES:
        return REQUEST
    if pattern.type == "object_pattern" and "searchParams" in spec.path:
        return Val(kind="container", fields={"searchParams": TAINTED}, taint=TAINTED.taint)
    return UNKNOWN


def _decorated(index: ScopeBase, param: Any) -> Val | None:
    """Nest ``@Query() q`` style parameters."""
    for child in param.children:
        if child.type != "decorator":
            continue
        text = index.text(child)
        name = text[1:].split("(")[0]
        if name in jm.REQUEST_DECORATORS:
            return REQUEST
        if name in jm.TAINTED_DECORATORS:
            coerced = any(pipe in text for pipe in jm.COERCING_PIPES)
            return CLEAN if coerced else TAINTED
    return None


def _handler_request_position(index: ScopeBase, fn: Any) -> int | None:
    """Parameter index of the request when ``fn`` is passed to ``app.get(...)``."""
    holder = fn.parent
    if holder is not None and holder.type == "array":
        holder = holder.parent
    if holder is None or holder.type != "arguments":
        return None
    call = holder.parent
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return None
    if index.text(callee.child_by_field_name("property")) not in jm.ROUTE_METHODS:
        return None
    receiver = callee.child_by_field_name("object")
    while receiver is not None and receiver.type == "call_expression":  # router.route(p).get(f)
        inner = receiver.child_by_field_name("function")
        receiver = inner.child_by_field_name("object") if inner.type == "member_expression" else None
    name = index.text(receiver).split(".")[-1].lower()
    if not name.endswith(jm.ROUTER_NAMES):
        return None
    params = fn.child_by_field_name("parameters")
    count = len(params.named_children) if params is not None else 1
    return 1 if count == 4 else 0


_CHECKS = ("test", "match", "includes", "indexof", "startswith", "endswith", "has", "some", "every")
_CHECK_WORDS = ("valid", "allow", "safe", "check", "saniti", "permit", "whitelist")


def guarded(index: ScopeBase, node: Any) -> bool:
    """A regex/allow-list test that gates the sink: confirmation is off."""
    scope = index.scope_of(node, function_only=True)
    for cur in walk(scope):
        if cur.type not in {"if_statement", "ternary_expression", "switch_statement"}:
            continue
        cond = cur.child_by_field_name("condition") or cur.child_by_field_name("value")
        encloses = cur.start_byte <= node.start_byte and node.end_byte <= cur.end_byte
        if cond is None or not (encloses or _exits(cur)):
            continue
        if any(_is_check(index, part) for part in walk(cond)):
            return True
    return False


def _exits(branch: Any) -> bool:
    body = branch.child_by_field_name("consequence")
    return body is not None and any(n.type in {"return_statement", "throw_statement"} for n in walk(body))


def _is_check(index: ScopeBase, node: Any) -> bool:
    if node.type == "binary_expression":
        op = index.text(node.child_by_field_name("operator"))
        sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
        return op in {"===", "==", "!==", "!="} and any(s.type == "string" for s in sides)
    if node.type != "call_expression":
        return False
    name = index.text(node.child_by_field_name("function")).split(".")[-1].lower()
    return name in _CHECKS or any(word in name for word in _CHECK_WORDS)
