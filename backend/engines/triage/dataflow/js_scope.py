"""Lexical scope index: every binding with all its definitions and references.

The verifier is flow-insensitive per binding: a variable's value is the union
of everything ever assigned to it anywhere it is visible (branches, loops,
closures, later callbacks), so statement order can never hide a definition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

FUNCTION_TYPES = frozenset(
    "function_declaration function_expression function arrow_function method_definition "
    "generator_function generator_function_declaration".split()
)
_BLOCK_SCOPES = frozenset(
    "program statement_block for_statement for_in_statement catch_clause switch_body class".split()
)
SCOPE_TYPES = FUNCTION_TYPES | _BLOCK_SCOPES
WRAPPERS = frozenset(
    "parenthesized_expression as_expression non_null_expression satisfies_expression "
    "type_assertion".split()
)


@dataclass
class Def:
    kind: str  # value | param | elem | keys | undefined | unknown
    node: Any = None
    path: tuple[str | None, ...] = ()
    default: Any = None
    fn: Any = None  # owning function for params
    index: int = 0
    param: Any = None  # raw parameter node (decorators)


@dataclass
class Binding:
    name: str
    kind: str  # var | let | const | param | import | function | class | unknown
    scope: Any
    origin: tuple[str, str | None] | None = None  # (module specifier, exported name)
    defs: list[Def] = field(default_factory=list)
    writes: list[Any] = field(default_factory=list)  # expression nodes merged in
    refs: list[Any] = field(default_factory=list)
    exported: bool = False


def walk(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.named_children))


def unwrap(node: Any) -> Any:
    while node is not None and node.type in WRAPPERS and node.named_children:
        idx = -1 if node.type == "type_assertion" else 0
        node = node.named_children[idx]
    return node


class ScopeBase:
    """Storage and name resolution; declaration passes live in ``js_declare``."""

    def __init__(self, source: bytes, root: Any) -> None:
        self.src = source
        self.root = root
        self.tables: dict[int, dict[str, Binding]] = {}
        self.is_module = False
        self.dynamic: list[Any] = []  # ``with`` blocks and ``eval`` calls

    def text(self, node: Any) -> str:
        if node is None:
            return ""
        return self.src[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def string_value(self, node: Any) -> str | None:
        node = unwrap(node)
        if node is None or node.type != "string":
            return None
        return self.text(node)[1:-1]

    def scope_of(self, node: Any, *, function_only: bool = False) -> Any:
        cur = node.parent
        wanted = FUNCTION_TYPES | {"program"} if function_only else SCOPE_TYPES
        while cur is not None and cur.type not in wanted:
            cur = cur.parent
        return cur if cur is not None else self.root

    def declare(self, scope: Any, name: str, kind: str) -> Binding:
        table = self.tables.setdefault(scope.id, {})
        binding = table.get(name)
        if binding is None:
            binding = table[name] = Binding(name, kind, scope)
        elif kind == "param" and binding.kind != "param":
            binding.kind = kind
        return binding

    def resolve(self, name: str, node: Any) -> Binding | None:
        cur = node
        while cur is not None:
            found = self.tables.get(cur.id, {}).get(name)
            if found is not None:
                return found
            cur = cur.parent
        return None

    def require_of(self, node: Any) -> str | None:
        """The module specifier when ``node`` is ``require("x")``."""
        node = unwrap(node)
        if node is not None and node.type == "await_expression" and node.named_children:
            node = node.named_children[0]
        if node is None or node.type != "call_expression":
            return None
        fn = node.child_by_field_name("function")
        if self.text(fn) not in {"require", "import"}:
            return None
        args = node.child_by_field_name("arguments")
        return self.string_value(args.named_children[0]) if args and args.named_children else None
