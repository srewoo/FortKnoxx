"""Fields for the Java dataflow engine: ``this.x``, ``object.x`` and ``OtherClass.x``.

Static fields live in the environment under ``static:Class.name``, so they fork
and join with it. A field is only known to be clean while nothing else can have
written it: aliasing an object, passing it on or calling a setter forgets that.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from .values import CLEAN, NO_CONST, UNKNOWN, Val, combine, join

STATIC = "static:"


def is_object(value: Val) -> bool:
    return (value.kind or "").startswith("local_object:")


def as_text(value: Val) -> Val:
    """What an object reads as in text is whatever its ``toString()``, ours or inherited, returns."""
    return join(value, UNKNOWN) if value.kind == "this" or is_object(value) else value


class FieldMixin:
    """Requires: text, eval, env, frames, path, project, methods, has_local_class, field_names, field_consts."""

    env: dict[str, Val]

    def _own_class(self) -> str:
        return Path(self.path).stem if self.path else ""

    # -------------------------------------------------------------- statics
    def statics(self) -> dict[str, Val]:
        return {k: v for k, v in self.env.items() if k.startswith(STATIC)}

    def shared_state(self, own_object: bool) -> dict[str, Val]:
        """What outlives the running method: static fields and, for calls on ``this``, its own fields."""
        out = self.statics()
        if own_object:
            hidden = self.frames[-1].locals
            own = {
                k for k in self.env if k.startswith("this.") or (k in self.field_names and k not in hidden)
            }
            out |= {k: self.env[k] for k in own}
        return out

    def forget_statics(self) -> None:
        """Code we can't see ran: it may have stored anything in a static field."""
        for key, value in self.statics().items():
            self.env[key] = join(value, UNKNOWN)

    def _static_field(self, cls: str, name: str) -> Val:
        """``cls.name`` for a class of this project: what this run stored there, else a constant."""
        key = f"{STATIC}{cls}.{name}"
        if key in self.env:
            return self.env[key]
        mutable = self.mutable_fields if cls in self.local_classes else self.project.mutable_fields(cls)
        if name in mutable:
            return UNKNOWN  # any other request may have written it
        if name in (self.fixed_fields if cls in self.local_classes else self.project.fixed_fields(cls)):
            return CLEAN  # enum value, or set at class load: never request data
        known = self.project.constant_field(cls, name) if self.project is not None else None
        return known if known is not None and known.const is not NO_CONST else UNKNOWN

    def member_types(self, cls: str, name: str) -> set[str]:
        """Declared types of ``name`` in the file of the project class ``cls``."""
        if cls in self.local_classes:
            return self.types.get(name, set())
        return self.project.declared_types(cls, name) if self.project is not None else set()

    # -------------------------------------------------------------- objects
    def forget_fields(self, node: Any) -> None:
        """The object named by ``node`` can now be changed from elsewhere."""
        name = self.text(node) if node is not None and node.type == "identifier" else None
        if name in self.env and is_object(self.env[name]):
            self.env[name] = _open(self.env[name])

    def after_call(self, node: Any, receiver: Val, args: list[Val]) -> None:
        """What a call may have done to the objects it was given."""
        arguments = node.child_by_field_name("arguments")
        for argument in arguments.named_children if arguments is not None else []:
            self.forget_fields(argument)
        if is_object(receiver) and self._may_write(receiver, self.text(node.child_by_field_name("name"))):
            self.forget_fields(node.child_by_field_name("object"))

    def _may_write(self, receiver: Val, method: str) -> bool:
        cls = (receiver.kind or "").split(":", 1)[1]
        if cls in self.local_classes:
            bodies = [(m, self.src) for m in self.methods.get(method, [])]
        else:
            bodies = [(m, src) for m, src, _ in self.project.methods(cls, method)] if self.project else []
        if not bodies:
            return True  # inherited, or not in the code we have
        kinds = {"assignment_expression", "update_expression"}
        for body, _src in bodies:
            stack = [body]
            while stack:
                node = stack.pop()
                own_call = node.type == "method_invocation" and node.child_by_field_name("object") is None
                if node.type in kinds or own_call:
                    return True
                stack.extend(node.named_children)
        return False

    # ---------------------------------------------------------- expressions
    def _e_field_access(self, node: Any) -> Val:
        obj = node.child_by_field_name("object")
        name = self.text(node.child_by_field_name("field"))
        if obj is not None and obj.type in {"identifier", "field_access", "scoped_identifier"}:
            path = self.text(obj)
            head, cls = path.split(".")[0], path.split(".")[-1]
            if head not in self.env and cls[:1].isupper() and self.has_local_class(cls):
                return self._static_field(cls, name)
            if head not in self.env and f"this.{head}" not in self.env and head not in self.field_names:
                if self.constant_of(path, name):
                    return CLEAN  # such as Locale.US / File.separator
                return self.class_ref(f"{path}.{name}")
        if obj is not None and obj.type == "this":
            if f"this.{name}" in self.env:
                return self.env[f"this.{name}"]
            return self.env.get(name, self.field_consts.get(name, UNKNOWN))
        if obj is None:
            return UNKNOWN
        holder = self.eval(obj)
        if is_object(holder):
            if holder.fields is not None and name in holder.fields:
                return holder.fields[name]
            return join(UNKNOWN, Val(taint=holder.taint))
        return combine([holder])

    def assign(self, target: Any, value: Val) -> None:
        if target.type == "identifier":
            name = self.text(target)
            self.env[name] = value
            if name in self.field_names and not (self.frames and name in self.frames[-1].locals):
                self.env[f"{STATIC}{self._own_class()}.{name}"] = value
        elif target.type == "field_access":
            self._assign_field(target, value)
        elif target.type == "array_access":
            arr = target.child_by_field_name("array")
            name = self._root_variable(arr)
            if name is not None:
                self._replace(name, join(self.env[name], value))

    def _assign_field(self, target: Any, value: Val) -> None:
        obj, name = target.child_by_field_name("object"), self.text(target.child_by_field_name("field"))
        holder = self.text(obj)
        if holder == "this":
            self.env[f"this.{name}"] = value
        elif holder in self.env:
            old = self.env[holder]
            if is_object(old):
                self.env[holder] = replace(old, fields={**(old.fields or {}), name: value})
            elif old.kind is None:
                # One field of an object we know nothing else about: no verdict for the others.
                self.env[holder] = join(old, UNKNOWN)
        elif self.has_local_class(holder.split(".")[-1]):
            self.env[f"{STATIC}{holder.split('.')[-1]}.{name}"] = value


def _open(value: Val) -> Val:
    """Same object, but a clean field may have been overwritten since; a tainted one stays tainted."""
    if value.fields is None:
        return value
    return replace(value, fields={k: join(v, UNKNOWN) for k, v in value.fields.items()})


__all__ = ["STATIC", "FieldMixin", "as_text", "is_object"]
