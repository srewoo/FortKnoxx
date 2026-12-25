"""Writes the Java engine cannot follow: mutators, out-arguments, closures."""

from __future__ import annotations

from typing import Any

from . import java_model as m
from .java_jdk import IMMUTABLE_TYPES
from .values import CLEAN, NO_CONST, TAINTED, UNKNOWN, ListModel, MapModel, Val, combine, join

_HANDLES = frozenset({"request", "response", "writer"})
_CLOSURES = {"lambda_expression", "class_body", "class_declaration", "method_reference"}
_EITHER_OR_WRAPPED = {"ternary_expression", "array_initializer", "array_creation_expression"}
_COLLECTIONS = frozenset(
    {"List", "ArrayList", "LinkedList", "Map", "HashMap", "Set", "HashSet", "StringBuilder"}
)
_CONTAINER_READS = frozenset(
    {
        "get",
        "getOrDefault",
        "indexOf",
        "lastIndexOf",
        "toArray",
        "containsValue",
        "equals",
        "stream",
    }
)


class WritesMixin:
    """Requires: text, env, pure_call, immutable, field_names."""

    env: dict[str, Val]

    def _root_variable(self, node: Any) -> str | None:
        """The tracked variable an expression such as ``a.b().c[0]`` starts from."""
        while node is not None:
            if node.type in {"identifier", "field_access"} and self.text(node) in self.env:
                return self.text(node)
            if node.type == "parenthesized_expression":
                node = node.named_children[0]
            elif node.type == "cast_expression":
                node = node.child_by_field_name("value")
            else:
                node = node.child_by_field_name("object") or node.child_by_field_name("array")
        return None

    def _replace(self, name: str, value: Val) -> None:
        """Store ``value`` under ``name`` and under every alias of the same object."""
        old = self.env.get(name)
        shared = old is not None and old is not CLEAN and old is not UNKNOWN and old is not TAINTED
        for key in [k for k, v in self.env.items() if shared and v is old]:
            self.env[key] = value
        self.env[name] = value

    def forget_value(self, name: str) -> None:
        """Code we do not model may have written anything into ``name``."""
        old = self.env.get(name)
        # Project objects are covered field by field (``after_call``).
        if (
            old is None
            or old.kind in _HANDLES
            or (old.kind or "").startswith("local_object:")
            or self.immutable(name)
        ):
            return
        self._replace(name, join(old, UNKNOWN))  # unknown: a write we did not see proves nothing

    def mutate(self, obj: Any, name: str, args: list[Val], receiver: Val) -> Val | None:
        """``sb.append(x)`` and friends: the arguments end up in the receiver."""
        if name not in m.RECEIVER_MUTATORS or obj is None or not args:
            return None
        var = self._root_variable(obj)
        if var is None:
            return None
        old = self.env[var]
        if old.kind in _HANDLES and self.text(obj) != var:
            return None  # ``response.getWriter().print(x)`` leaves ``response`` as it was
        merged = combine([old, receiver, *args])
        if name in m.EDITING_MUTATORS:
            merged = merged.edited()
        if old.kind not in _HANDLES and not (self.pure_call(obj, name) or self.leaves_arguments(obj, name)):
            merged = join(merged, UNKNOWN)
        # Keep the receiver's identity (e.g. a response writer stays a writer).
        self._replace(var, merged.without_structure(old.kind))
        return self.env[var]

    def views(self, name: str, value: Any) -> None:
        """``row = grid[0]``: a write through ``name`` would reach the value it came from."""
        types = self.types.get(name, set())
        if value is None or not any(t.endswith("[]") or t in _COLLECTIONS for t in types):
            return
        if value.type in {"identifier", "array_access", "method_invocation", "field_access"}:
            source = self._root_variable(value)
            if source is not None and source != name:
                self.forget_value(source)

    def share(self, node: Any) -> None:
        """``node``'s object is now reachable another way: writes to it may go unseen."""
        while node is not None and node.type in {"parenthesized_expression", "cast_expression"}:
            node = node.child_by_field_name("value") or node.named_children[0]
        if node is not None and node.type in _EITHER_OR_WRAPPED:
            for inner in node.named_children:  # a condition read on the way only costs precision
                self.share(inner)
            return
        if node is None or not self._hands_over_object(node):
            return
        name = self._root_variable(node)
        if name is None or self.env[name].const is not NO_CONST:
            return
        if node.type == "identifier":
            self.forget_fields(node)
        self.forget_value(name)

    def share_captured(self, node: Any) -> None:
        """Whatever ``node`` mentions may be kept by whoever it is handed to."""
        stack = [node]
        while stack:
            cur = stack.pop()
            stack.extend(cur.named_children)
            name = self.text(cur) if cur.type in {"identifier", "field_access"} else None
            if name in self.env and self.env[name].const is NO_CONST:
                self.forget_fields(cur)
                self.forget_value(name)

    def share_widened(self, node: Any, holds_array: bool) -> None:
        """An array held as ``Object`` can be written through a cast we do not connect to it."""
        while node is not None and node.type in {"parenthesized_expression", "cast_expression"}:
            node = node.child_by_field_name("value") or node.named_children[0]
        if node is None or holds_array or node.type not in {"identifier", "field_access"}:
            return
        if any(t.endswith("[]") for t in self.declared(node)):
            self.share(node)

    def _hands_over_object(self, node: Any) -> bool:
        """A variable or field, or an element read out of a container that may hold more."""
        if node.type == "method_invocation":
            return self.text(node.child_by_field_name("name")) == "get"
        if node.type == "array_access":
            types = self.types.get(self.text(node.child_by_field_name("array")), set())
            return not types or not {t.removesuffix("[]") for t in types} <= IMMUTABLE_TYPES
        return node.type in {"identifier", "field_access"}

    def written_arguments(self, node: Any) -> None:
        """A call may fill any array, builder or collection it is handed."""
        arguments = node.child_by_field_name("arguments")
        stack = list(arguments.named_children) if arguments is not None else []
        while stack:
            child = stack.pop()
            # A cast, wrapper array, ternary or nested call hands the same object over.
            stack.extend(child.named_children)
            if child.type in {"identifier", "field_access"} and self.text(child) in self.env:
                self.forget_value(self.text(child))

    def captured_writes(self, node: Any) -> None:
        """A lambda or inner class may change, at any time, what it captured."""
        if node is None:
            return
        stack = [node]
        while stack:
            cur = stack.pop()
            stack.extend(cur.named_children)
            target = None
            if cur.type == "method_invocation":
                target = cur.child_by_field_name("object")
                for arg in cur.child_by_field_name("arguments").named_children:
                    self._unseen_root(arg)
            elif cur.type == "assignment_expression":
                target = cur.child_by_field_name("left")
            elif cur.type == "method_reference":
                target = cur.named_children[0] if cur.named_children else None
            self._unseen_root(target)
            self._kept_by(cur)

    def _kept_by(self, node: Any) -> None:
        """A closure or class body can also hand out, later, the object it captured."""
        if node.type == "field_declaration":
            for decl in (c for c in node.named_children if c.type == "variable_declarator"):
                value = decl.child_by_field_name("value")
                if value is not None:
                    self.share_captured(value)
        elif node.type == "return_statement" and node.named_children:
            self.share(node.named_children[0])
        elif node.type == "assignment_expression":
            self.share(node.child_by_field_name("right"))
        elif node.type == "lambda_expression":
            body = node.child_by_field_name("body")
            if body.type != "block":
                self.share(body)

    def _unseen_root(self, node: Any) -> None:
        name = self._root_variable(node)
        if name is not None:
            self.forget_value(name)

    def has_closure_write(self, node: Any) -> None:
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _CLOSURES:
                self.captured_writes(cur)
            else:
                stack.extend(cur.named_children)

    # ------------------------------------------------------------ containers
    def _container_call(self, recv: Val, name: str, args: list[Val]) -> Val | None:
        c = recv.container
        key = args[0].const if args else NO_CONST
        if isinstance(c, MapModel):
            if name == "put" and len(args) == 2:
                c.put(key, args[1])
                return CLEAN
            if name in {"get", "getOrDefault", "remove"} and args:
                return recv.item(key)
        if isinstance(c, ListModel):
            if name == "add" and len(args) == 1:
                c.add(args[0])
                return CLEAN
            if name == "add" and len(args) == 2:
                c.exact = False
                c.add(args[1])
                return CLEAN
            if name == "remove" and args:
                removed = recv.item(key)  # List.remove(int) RETURNS the element
                c.remove(key)
                return removed
            if name == "get" and args:
                return recv.item(key)
        if name in {"size", "isEmpty", "containsKey", "contains", "clear"}:
            return CLEAN
        if args and name not in _CONTAINER_READS:
            self._store_anywhere(c, combine(args))  # addAll, putAll, set ...
        return recv.flat().without_structure()

    def _store_anywhere(self, container: Any, value: Val) -> None:
        if isinstance(container, MapModel):
            container.put(NO_CONST, value.flat())
        else:
            container.add(value.flat())
            container.exact = False


__all__ = ["WritesMixin"]
