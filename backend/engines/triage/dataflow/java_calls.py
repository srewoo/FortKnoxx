"""Object creation and method calls for the Java dataflow engine."""

from __future__ import annotations

from typing import Any

from . import java_model as m
from .java_fields import as_text
from .java_fold import fold_string
from .java_jdk import JDK_CTORS, STORING_CALLS
from .java_names import NamesMixin
from .java_writes import WritesMixin
from .values import CLEAN, TAINTED, UNKNOWN, ListModel, MapModel, Taint, Val, combine, join


class CallsMixin(NamesMixin, WritesMixin):
    """Requires: eval, text, on_call, after_call, call_local, construct, forget_statics, project."""

    env: dict[str, Val]

    # ---------------------------------------------------------------- calls
    def _args(self, node: Any) -> list[Val]:
        args = node.child_by_field_name("arguments")
        return [self.eval(a) for a in args.named_children] if args is not None else []

    def _e_object_creation_expression(self, node: Any) -> Val:
        written = self.text(node.child_by_field_name("type")).split("<")[0]
        type_name = written.split(".")[-1]
        args = self._args(node)
        for body in (c for c in node.named_children if c.type == "class_body"):
            self.captured_writes(body)
        if type_name in m.MAP_TYPES:
            return Val(container=MapModel())
        if type_name in m.LIST_TYPES:
            return Val(container=ListModel(exact=not args))
        self.on_call("new", type_name, CLEAN, args, node)
        if type_name in m.REMOTE_CTORS:
            return Val(kind=m.REMOTE_CTORS[type_name])
        if self.has_local_class(type_name):
            made = self._new_project_object(type_name, args)
            self.written_arguments(node)  # its constructor may fill what it was handed
            return made
        out = combine(args) if type_name in m.PRESERVING_CTORS else combine(args).edited()
        if type_name in JDK_CTORS and self.is_library(written):
            return out
        self.written_arguments(node)
        return join(out, UNKNOWN)  # a library object may hold anything

    def _new_project_object(self, type_name: str, args: list[Val]) -> Val:
        fields = self.construct(type_name, args)
        if fields is None and any(a.kind == "request" or a.taint != Taint.CLEAN for a in args):
            # Constructor not modelled but it was handed attacker data:
            # every field may hold it.
            return Val(kind=f"local_object:{type_name}", fields=None, taint=combine(args).taint)
        return Val(kind=f"local_object:{type_name}", fields=fields)

    def _e_method_invocation(self, node: Any) -> Val:
        obj_node = node.child_by_field_name("object")
        receiver = self.eval(obj_node) if obj_node is not None else Val(kind="this")
        if self.text(node.child_by_field_name("name")) in STORING_CALLS:
            for argument in node.child_by_field_name("arguments").named_children:
                self.share(argument)
                if argument.type == "lambda_expression":  # ``computeIfAbsent(k, x -> parts)``
                    self.share_captured(argument)
        args = self._args(node)
        result = self._call(node, obj_node, receiver, args)
        self.after_call(node, receiver, args)
        return result

    def _call(self, node: Any, obj_node: Any, receiver: Val, args: list[Val]) -> Val:
        name = self.text(node.child_by_field_name("name"))
        self.on_call("call", name, receiver, args, node)
        modelled = self._source_call(obj_node, name, receiver)
        if modelled is None and receiver.container is not None:
            modelled = self._container_call(receiver, name, args)
        if modelled is not None:
            return modelled
        if obj_node is None or receiver.kind == "this" or (receiver.kind or "").startswith("local_object:"):
            local = self._project_call(node, name, receiver, args)
            if local is not None:
                return local
        if self.project is not None and self.project.defines_method(name):
            self.forget_statics()  # an interface or an overload: some method of this project ran
        return self._library_call(node, obj_node, name, receiver, args)

    def _source_call(self, obj_node: Any, name: str, receiver: Val) -> Val | None:
        """Request, response and remote-stream calls."""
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
        return None

    def _project_call(self, node: Any, name: str, receiver: Val, args: list[Val]) -> Val | None:
        cls = receiver.kind.split(":", 1)[1] if (receiver.kind or "").startswith("local_object:") else None
        local = self.call_local(name, args, node, cls, receiver.fields)
        if local is None:
            return None
        self.written_arguments(node)
        # An object of unmodelled state that was built from attacker
        # data taints whatever it returns.
        return combine([local, Val(taint=receiver.taint)]) if receiver.taint != Taint.CLEAN else local

    def _library_call(self, node: Any, obj_node: Any, name: str, receiver: Val, args: list[Val]) -> Val:
        """A call we cannot follow: trusted only for what it really is."""
        args = [as_text(a) for a in args]
        if name in m.UNIVERSAL_SANITIZERS and self.narrowing(obj_node, name):
            return CLEAN
        families = m.sanitized_families(name)
        if families and self.escaper(obj_node, name):
            return (combine(args) if args else receiver).sanitize(families)
        folded = fold_string(receiver, name, args)
        if folded is not None:
            return folded
        pure = self.pure_call(obj_node, name)
        if not self.leaves_arguments(obj_node, name):
            self.written_arguments(node)
        mutated = self.mutate(obj_node, name, args, receiver)
        if mutated is not None:
            return mutated
        out = combine([receiver, *args])
        out = out if name in m.PRESERVING_METHODS else out.edited()
        return out if pure else join(out, UNKNOWN)


__all__ = ["CallsMixin"]
