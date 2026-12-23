"""Guards that prove a request value harmless, recognised by their exact shape.

    full := filepath.Join(root, input)
    if !strings.HasPrefix(full, root+string(os.PathSeparator)) { return }

    var host = regexp.MustCompile(`^[a-z0-9.]+$`)
    if !host.MatchString(input) { return }

A wrong answer here hides a vulnerability, so everything else is no proof: the
value is defined once in the whole function, definition and check stand directly
in the function body in this order, the failing branch ends with ``return``, and
the flagged lines hold one statement that uses no other variable.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .go_nodes import expressions, field, named, root_name, string_value, text, walk
from .go_package_vars import constant_text

_SEPARATORS = ("string(os.PathSeparator)", "string(filepath.Separator)", '"/"')
_ALLOWLIST = re.compile(r"^\^\[([^\]\\]+)\](?:[+*]|\{\d+(?:,\d*)?\})\$$")
# No dash: it starts options.
_SAFE_CLASS = re.compile(r"^(?:a-z|A-Z|0-9|a-f|A-F|[A-Za-z0-9_.])+$")
# After these the next word is a program to run.
_LAUNCHERS = frozenset(
    {"", "sudo", "env", "nohup", "exec", "time", "nice", "xargs", "eval", "command", "sh", "bash"}
)
_STATEMENTS = frozenset(
    {"short_var_declaration", "assignment_statement", "expression_statement", "return_statement"}
)
_NAME_FIELDS = {
    "short_var_declaration": "left",
    "assignment_statement": "left",
    "range_clause": "left",
    "receive_statement": "left",
    "type_switch_statement": "alias",
}


def _declared_names(node: Any) -> list[str]:
    """Names listed before the type in ``var a, b T`` or a parameter list."""
    return [
        text(c) for i, c in enumerate(node.children) if node.field_name_for_child(i) == "name" and c.is_named
    ]


def writes(fn: Any) -> Counter[str]:
    """How often each name gets a value anywhere in ``fn``: defined, assigned, or its address taken."""
    found: Counter[str] = Counter()
    for node in walk(fn):
        if node.type in _NAME_FIELDS:
            found.update(root_name(t) or text(t) for t in expressions(field(node, _NAME_FIELDS[node.type])))
        elif node.type in {
            "var_spec",
            "const_spec",
            "parameter_declaration",
            "variadic_parameter_declaration",
        }:
            found.update(_declared_names(node))
        elif node.type in {"inc_statement", "dec_statement"}:
            found[root_name(named(node)[0]) or ""] += 1
        elif node.type == "unary_expression" and text(node).startswith("&"):
            found[root_name(node) or ""] += 2  # it may change anywhere
    return found


def _statements(block: Any) -> list[Any]:
    """Direct statements of a block, in order."""
    out = []
    for child in named(block):
        out += named(child) if child.type == "statement_list" else [child]
    return out


def _sink_statement(flow: Any, fn: Any) -> Any | None:
    """The one simple statement on the flagged lines, if every call there belongs to it."""
    hits = [n for n in walk(fn) if n.type in _STATEMENTS and flow.starts_in_target(n)]
    if len(hits) != 1:
        return None
    calls = [n for n in walk(fn) if n.type == "call_expression" and flow.starts_in_target(n)]
    inside = all(hits[0].start_byte <= c.start_byte and c.end_byte <= hits[0].end_byte for c in calls)
    return hits[0] if inside else None


def _constant(flow: Any, name: str, written: Counter[str]) -> str | None:
    if written[name]:
        return None
    if flow.resolver is not None:
        return flow.resolver.constant_text(name)
    return constant_text([("", flow.root)], name)


def _uses(flow: Any, sink: Any, written: Counter[str]) -> list[Any]:
    """Identifiers the statement reads, without packages, constants and literals."""
    read = field(sink, "right") if sink.type in _NAME_FIELDS else sink
    out = []
    for node in walk(read):
        if node.type != "identifier":
            continue
        name, parent = text(node), node.parent
        is_package = parent.type == "selector_expression" and name in flow.imports and not written[name]
        if is_package or name in {"nil", "true", "false"} or _constant(flow, name, written) is not None:
            continue
        out.append(node)
    return out


def _failed_check(statement: Any) -> tuple[str, str, list[Any]] | None:
    """``(owner, method, arguments)`` of ``if !owner.method(arguments) { ...; return }``."""
    if statement.type != "if_statement" or field(statement, "initializer") is not None:
        return None
    body, condition = _statements(field(statement, "consequence")), field(statement, "condition")
    if not body or body[-1].type != "return_statement":
        return None
    if condition.type != "unary_expression" or not text(condition).startswith("!"):
        return None
    call = field(condition, "operand")
    callee = field(call, "function") if call.type == "call_expression" else None
    if callee is None or callee.type != "selector_expression":
        return None
    return text(field(callee, "operand")), text(field(callee, "field")), named(field(call, "arguments"))


def _is_contained(flow: Any, definition: Any, arguments: list[Any], written: Counter[str]) -> bool:
    """``x := filepath.Join(root, ...)`` checked against ``root + separator``, root a fixed absolute folder."""
    packages = {"strings": "strings", "filepath": "path/filepath", "os": "os"}
    if any(written[n] or flow.imports.get(n, p) != p for n, p in packages.items()) or len(arguments) != 2:
        return False
    prefix = arguments[1]
    if prefix.type != "binary_expression" or text(field(prefix, "right")) not in _SEPARATORS:
        return False
    base = field(prefix, "left")
    folder = _constant(flow, text(base), written) if base.type == "identifier" else string_value(base)
    if not folder or not folder.startswith("/") or len(folder) < 2:
        return False
    made = expressions(field(definition, "right"))
    if (
        len(made) != 1
        or made[0].type != "call_expression"
        or text(field(made[0], "function")) != "filepath.Join"
    ):
        return False
    parts = named(field(made[0], "arguments"))
    return bool(parts) and text(parts[0]) == text(base)


def _allows_only_harmless(flow: Any, owner: str, written: Counter[str]) -> bool:
    """``var owner = regexp.MustCompile(`^[...]+$`)`` at package level, never replaced in this file."""
    if written[owner] or flow.imports.get("regexp") != "regexp" or writes(flow.root)[owner] != 1:
        return False
    for spec in (n for top in named(flow.root) if top.type == "var_declaration" for n in walk(top)):
        if spec.type != "var_spec" or _declared_names(spec) != [owner]:
            continue
        value = expressions(field(spec, "value"))
        if len(value) != 1 or value[0].type != "call_expression":
            return False
        pattern = named(field(value[0], "arguments"))
        if text(field(value[0], "function")) != "regexp.MustCompile" or len(pattern) != 1:
            return False
        allowed = _ALLOWLIST.match(string_value(pattern[0]) or "")
        return bool(allowed and _SAFE_CLASS.match(allowed.group(1)))
    return False


def _is_plain_argument(use: Any) -> bool:
    """``"ping -c 1 " + x``: the text before it already names the program."""
    joined = use.parent
    if (
        joined.type != "binary_expression"
        or field(joined, "right") != use
        or text(field(joined, "operator")) != "+"
    ):
        return False
    before = string_value(field(joined, "left")) or ""
    words = re.split(r"[;&|`(\n]", before)[-1].split()
    return before.endswith(" ") and bool(words) and words[0].rsplit("/", 1)[-1] not in _LAUNCHERS


def guard_reason(flow: Any, fn: Any, family: str) -> str | None:
    """Why the sink on the flagged line is safe although request data reaches it, or None."""
    sink = _sink_statement(flow, fn) if family in {"path_traversal", "injection.command"} else None
    if sink is None:
        return None
    written = writes(fn)
    uses = _uses(flow, sink, written)
    names = {text(u) for u in uses}
    if len(names) != 1 or written[min(names)] != 1:
        return None
    name, definition = min(names), None
    for statement in _statements(field(fn, "body")):
        if statement.start_byte >= sink.start_byte:
            break
        if statement.type == "short_var_declaration":
            if name in [text(t) for t in expressions(field(statement, "left"))]:
                definition = statement
            continue
        check = _failed_check(statement) if definition is not None else None
        if check is None or statement.end_byte > sink.start_byte:
            continue
        owner, method, arguments = check
        if not arguments or text(arguments[0]) != name:
            continue
        if family == "path_traversal":
            if (owner, method) == ("strings", "HasPrefix") and _is_contained(
                flow, definition, arguments, written
            ):
                return "the path is checked to stay inside a fixed folder"
            continue
        plain = method == "MatchString" and len(arguments) == 1 and all(_is_plain_argument(u) for u in uses)
        if plain and _allows_only_harmless(flow, owner, written):
            return "the value is checked against a list of harmless characters"
    return None
