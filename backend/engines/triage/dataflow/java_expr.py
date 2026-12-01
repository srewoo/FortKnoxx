"""Expression evaluation for the Java dataflow verifier (tree-sitter AST)."""

from __future__ import annotations

from typing import Any

from . import java_model as m
from .values import CLEAN, NO_CONST, TAINTED, UNKNOWN, ListModel, MapModel, Taint, Val, combine, const, join

_ARITH = {
    "+": lambda a, b: a + b if not (isinstance(a, str) or isinstance(b, str)) else f"{a}{b}",
    "-": lambda a, b: a - b,
    "*": lambda a, b: a * b,
    "/": lambda a, b: int(a / b) if isinstance(a, int) and isinstance(b, int) else a / b,
    "%": lambda a, b: a % b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "&&": lambda a, b: bool(a) and bool(b),
    "||": lambda a, b: bool(a) or bool(b),
}


class ExprMixin:
    """Requires: self.text(node), self.env (dict), self.call_local(name, args, node)."""

    env: dict[str, Val]

    def text(self, node: Any) -> str:  # pragma: no cover - provided by host class
        raise NotImplementedError

    def call_local(self, name: str, args: list[Val], node: Any, cls: str | None = None) -> Val | None:  # pragma: no cover
        raise NotImplementedError

    def on_call(self, kind: str, name: str, receiver: Val, args: list[Val], node: Any) -> None:  # pragma: no cover
        return None

    def eval(self, node: Any) -> Val:
        if node is None:
            return CLEAN
        handler = getattr(self, f"_e_{node.type}", None)
        if handler is not None:
            return handler(node)
        if node.type.endswith("_literal") or node.type in {"true", "false"}:
            return self._literal(node)
        self.uncertain = True
        return combine([self.eval(c) for c in node.named_children]) if node.named_children else UNKNOWN

    # ---------------------------------------------------------------- leaves
    def _literal(self, node: Any) -> Val:
        raw = self.text(node)
        t = node.type
        try:
            if t == "string_literal":
                return const(raw[1:-1].encode().decode("unicode_escape"))
            if t == "character_literal":
                return const(raw[1:-1].encode().decode("unicode_escape"))
            if t in {"decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal"}:
                return const(int(raw.rstrip("lL").replace("_", ""), 0))
            if t == "decimal_floating_point_literal":
                return const(float(raw.rstrip("fFdD")))
            if t in {"true", "false"}:
                return const(t == "true")
        except (ValueError, UnicodeDecodeError):
            pass
        return CLEAN  # null, class literals, unparseable numerics: never attacker data

    def _e_identifier(self, node: Any) -> Val:
        name = self.text(node)
        if name in self.env:
            return self.env[name]
        if f"this.{name}" in self.env:
            return self.env[f"this.{name}"]
        consts = getattr(self, "field_consts", {})
        if name in consts:
            return consts[name]
        if name[:1].isupper():
            # Class reference: a project class enables static-call resolution,
            # anything else (``Integer``, ``Runtime``) carries no data.
            return Val(kind=f"local_object:{name}") if self.has_local_class(name) else CLEAN
        return UNKNOWN

    def _e_this(self, node: Any) -> Val:
        return Val(kind="this")

    def _e_field_access(self, node: Any) -> Val:
        obj = node.child_by_field_name("object")
        if obj is not None and obj.type in {"identifier", "field_access", "scoped_identifier"}:
            head = self.text(obj).split(".")[0]
            if head not in self.env and (head[:1].isupper() or head in {"java", "javax", "org", "com"}):
                return CLEAN  # static constant such as Locale.US / File.separator
        if obj is not None and obj.type == "this":
            field = self.text(node.child_by_field_name("field"))
            if f"this.{field}" in self.env:
                return self.env[f"this.{field}"]
            return self.env.get(field, getattr(self, "field_consts", {}).get(field, UNKNOWN))
        return combine([self.eval(obj)]) if obj is not None else UNKNOWN

    def _e_parenthesized_expression(self, node: Any) -> Val:
        return self.eval(node.named_children[0]) if node.named_children else CLEAN

    def _e_cast_expression(self, node: Any) -> Val:
        return self.eval(node.child_by_field_name("value"))

    def _e_class_literal(self, node: Any) -> Val:
        return CLEAN

    def _e_lambda_expression(self, node: Any) -> Val:
        return UNKNOWN

    def _e_method_reference(self, node: Any) -> Val:
        return UNKNOWN

    def _e_instanceof_expression(self, node: Any) -> Val:
        return CLEAN  # boolean, value unknown

    # ------------------------------------------------------------ operators
    def _e_binary_expression(self, node: Any) -> Val:
        left = self.eval(node.child_by_field_name("left"))
        right = self.eval(node.child_by_field_name("right"))
        op = self.text(node.child_by_field_name("operator"))
        if left.const is not NO_CONST and right.const is not NO_CONST and op in _ARITH:
            try:
                return const(_ARITH[op](left.const, right.const))
            except (TypeError, ZeroDivisionError, ValueError):
                pass
        if op in {">", "<", ">=", "<=", "==", "!=", "&&", "||"}:
            return CLEAN  # boolean result carries no string payload
        return combine([left, right])

    def _e_unary_expression(self, node: Any) -> Val:
        operand = self.eval(node.child_by_field_name("operand"))
        op = self.text(node.child_by_field_name("operator"))
        if operand.const is not NO_CONST:
            try:
                return const({"!": lambda v: not v, "-": lambda v: -v, "+": lambda v: v}[op](operand.const))
            except (KeyError, TypeError):
                pass
        return Val(taint=operand.taint)

    def _e_ternary_expression(self, node: Any) -> Val:
        cond = self.eval(node.child_by_field_name("condition"))
        yes, no = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if cond.const is True:
            return self.eval(yes)
        if cond.const is False:
            return self.eval(no)
        return join(self.eval(yes), self.eval(no))

    def _e_update_expression(self, node: Any) -> Val:
        return CLEAN

    def _e_assignment_expression(self, node: Any) -> Val:
        left = node.child_by_field_name("left")
        op = self.text(node.child_by_field_name("operator"))
        value = self.eval(node.child_by_field_name("right"))
        if op != "=":
            value = combine([self.eval(left), value])
        self.assign(left, value)
        return value

    def assign(self, target: Any, value: Val) -> None:
        if target.type == "identifier":
            self.env[self.text(target)] = value
        elif target.type == "field_access" and self.text(target.child_by_field_name("object")) == "this":
            self.env[f"this.{self.text(target.child_by_field_name('field'))}"] = value
        elif target.type == "array_access":
            arr = target.child_by_field_name("array")
            if arr is not None and arr.type == "identifier":
                name = self.text(arr)
                self.env[name] = join(self.env.get(name, CLEAN), value)

    # --------------------------------------------------------------- arrays
    def _e_array_access(self, node: Any) -> Val:
        return Val(taint=self.eval(node.child_by_field_name("array")).flat().taint,
                   sanitized_for=self.eval(node.child_by_field_name("array")).sanitized_for)

    def _e_array_initializer(self, node: Any) -> Val:
        return combine([self.eval(c) for c in node.named_children])

    def _e_array_creation_expression(self, node: Any) -> Val:
        init = node.child_by_field_name("value")
        return self.eval(init) if init is not None else CLEAN

    # ---------------------------------------------------------------- calls
    def _args(self, node: Any) -> list[Val]:
        args = node.child_by_field_name("arguments")
        return [self.eval(a) for a in args.named_children] if args is not None else []

    def _e_object_creation_expression(self, node: Any) -> Val:
        type_name = self.text(node.child_by_field_name("type")).split("<")[0].split(".")[-1]
        args = self._args(node)
        if type_name in m.MAP_TYPES:
            return Val(container=MapModel())
        if type_name in m.LIST_TYPES:
            return Val(container=ListModel(exact=not args))
        self.on_call("new", type_name, CLEAN, args, node)
        if type_name in m.REMOTE_CTORS:
            return Val(kind=m.REMOTE_CTORS[type_name])
        if self.has_local_class(type_name):
            fields = self.construct(type_name, args)
            if fields is None and any(a.kind == "request" or a.taint != Taint.CLEAN for a in args):
                # Constructor not modelled but it was handed attacker data:
                # every field may hold it.
                return Val(kind=f"local_object:{type_name}", fields=None, taint=combine(args).taint)
            return Val(kind=f"local_object:{type_name}", fields=fields)
        return combine(args)

    def _e_method_invocation(self, node: Any) -> Val:
        name = self.text(node.child_by_field_name("name"))
        obj_node = node.child_by_field_name("object")
        receiver = self.eval(obj_node) if obj_node is not None else Val(kind="this")
        args = self._args(node)
        self.on_call("call", name, receiver, args, node)

        if receiver.kind == "response" and name in {"getWriter", "getOutputStream"}:
            return Val(kind="writer")
        if receiver.kind == "request":
            return CLEAN if name in m.REQUEST_SAFE_METHODS else TAINTED
        if (receiver.kind, name) in m.REMOTE_DATA_METHODS:
            return TAINTED
        if (receiver.kind, name) in m.REMOTE_TRANSITIONS:
            return Val(kind=m.REMOTE_TRANSITIONS[(receiver.kind, name)])
        if name in m.GLOBAL_SOURCE_METHODS and obj_node is not None:
            return TAINTED if receiver.flat().taint == Taint.TAINTED else UNKNOWN
        if name in m.LOCAL_SOURCE_METHODS and obj_node is not None:
            return UNKNOWN
        if receiver.container is not None:
            handled = self._container_call(receiver, name, args)
            if handled is not None:
                return handled
        if obj_node is None or receiver.kind == "this" or (receiver.kind or "").startswith("local_object:"):
            cls = receiver.kind.split(":", 1)[1] if (receiver.kind or "").startswith("local_object:") else None
            local = self.call_local(name, args, node, cls, receiver.fields)
            if local is not None:
                # An object of unmodelled state that was built from attacker
                # data taints whatever it returns.
                return combine([local, Val(taint=receiver.taint)]) if receiver.taint != Taint.CLEAN else local
        if name in m.UNIVERSAL_SANITIZERS:
            return CLEAN
        families = m.sanitized_families(name)
        if families:
            base = combine(args) if args else receiver
            return Val(taint=base.taint, sanitized_for=base.sanitized_for | families)
        folded = self._fold_string(receiver, name, args)
        if folded is not None:
            return folded
        if name in m.RECEIVER_MUTATORS and obj_node is not None and obj_node.type == "identifier" and args:
            var = self.text(obj_node)
            old = self.env.get(var, CLEAN)
            merged = combine([old, *args])
            # Keep the receiver's identity (e.g. a response writer stays a writer).
            self.env[var] = Val(taint=merged.taint, sanitized_for=merged.sanitized_for, kind=old.kind)
            return self.env[var]
        return combine([receiver, *args])

    def _container_call(self, recv: Val, name: str, args: list[Val]) -> Val | None:
        c = recv.container
        key = args[0].const if args else NO_CONST
        if isinstance(c, MapModel):
            if name == "put" and len(args) == 2:
                c.put(key, args[1])
                return CLEAN
            if name in {"get", "getOrDefault", "remove"} and args:
                return c.get(key)
        if isinstance(c, ListModel):
            if name == "add" and len(args) == 1:
                c.add(args[0])
                return CLEAN
            if name == "add" and len(args) == 2:
                c.exact = False
                c.add(args[1])
                return CLEAN
            if name == "remove" and args:
                removed = c.get(key)  # List.remove(int) RETURNS the element
                c.remove(key)
                return removed
            if name == "get" and args:
                return c.get(key)
        if name in {"size", "isEmpty", "containsKey", "contains", "clear"}:
            return CLEAN
        return Val(taint=recv.flat().taint, sanitized_for=recv.flat().sanitized_for)

    @staticmethod
    def _fold_string(recv: Val, name: str, args: list[Val]) -> Val | None:
        if name not in m.FOLDABLE_STRING_METHODS or recv.const is NO_CONST:
            return None
        if any(a.const is NO_CONST for a in args):
            return None
        vals = [a.const for a in args]
        s = recv.const
        try:
            if name == "charAt":
                return const(str(s)[vals[0]])
            if name == "substring":
                return const(str(s)[vals[0]:vals[1]] if len(vals) > 1 else str(s)[vals[0]:])
            if name in {"toUpperCase", "toLowerCase", "trim", "toString"}:
                return const({"toUpperCase": str.upper, "toLowerCase": str.lower, "trim": str.strip}.get(name, str)(str(s)))
            if name == "length":
                return const(len(str(s)))
            if name == "equals":
                return const(s == vals[0])
            if name == "concat":
                return const(f"{s}{vals[0]}")
        except (IndexError, TypeError):
            return None
        return None

    def has_local_class(self, name: str) -> bool:  # pragma: no cover - host class
        return False

    def construct(self, cls: str, args: list[Val]) -> dict[str, Val] | None:  # pragma: no cover
        return None


__all__ = ["ExprMixin", "Taint"]
