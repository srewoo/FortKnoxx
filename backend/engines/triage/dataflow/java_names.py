"""Who a name in a Java file really is: library class, typed variable or unknown."""

from __future__ import annotations

from typing import Any

from . import java_jdk as jdk
from . import java_model as m
from .values import CLEAN, UNKNOWN, Val

_JDK_ROOTS = ("java", "javax")
_PATH_NODES = {"identifier", "field_access", "scoped_identifier", "scoped_type_identifier"}


def simple_type(text: str) -> str:
    """``java.util.List<String>[]`` -> ``List``."""
    return text.split("<")[0].split("[")[0].strip().split(".")[-1]


class NamesMixin:
    """Requires: text, env, has_local_class, member_types, imports, wildcards, static_imports, types."""

    env: dict[str, Val]

    def is_library(self, written: str) -> bool:
        """``written`` (simple or qualified) is the library class of that name."""
        written = "".join(written.split())  # a long qualified name may wrap over lines
        name = written.split(".")[-1]
        packages = jdk.LIBRARY_PACKAGES.get(name)
        if packages is None or self.has_local_class(name) or name in self.env:
            return False
        if "." in written:
            return written.startswith(packages)
        imported = self.imports.get(name)
        if imported is not None:
            return imported.startswith(packages)
        # A wildcard import of some other library could provide this name.
        return "java.lang" in packages or all(w.startswith(("java", *packages)) for w in self.wildcards)

    def class_ref(self, written: str) -> Val:
        """A dotted path that is not a variable: a class, or a package on the way to one."""
        written = "".join(written.split())
        name = written.split(".")[-1]
        if written.split(".")[0] not in _JDK_ROOTS and name[:1].isupper() and self.has_local_class(name):
            return Val(kind=f"local_object:{name}")  # this project's class, written in full
        if written.split(".")[0] in _JDK_ROOTS or self.is_library(written):
            return CLEAN
        if "." in written and name[:1].islower():
            return CLEAN  # a package segment; the class that follows is judged on its own
        return UNKNOWN

    def constant_of(self, owner: str, name: str) -> bool:
        """``owner.name`` is a constant of the JDK or of a sanitizer library."""
        if not (name.isupper() or name in {"separator", "separatorChar", "pathSeparator"}):
            return False
        return "".join(owner.split()).split(".")[0] in _JDK_ROOTS or self.is_library(owner)

    def declared(self, obj: Any) -> set[str]:
        """Declared types of the variable or ``this.field`` named by ``obj``."""
        text = self.text(obj)
        if obj.type == "field_access":
            if not text.startswith("this."):
                return set()
            text = text[5:]
        return self.types.get(text, set())

    def trusted_types(self, obj: Any, allowed: frozenset[str]) -> bool:
        """Every declared type of ``obj`` is in ``allowed`` and is the library's, not a namesake."""
        types = {t.removesuffix("[]") for t in self.declared(obj)}
        return bool(types) and all(t in allowed and self._library_type(t) for t in types)

    def _library_type(self, name: str) -> bool:
        if not name[:1].isupper():
            return True  # a primitive
        if name in jdk.LIBRARY_PACKAGES:
            return self.is_library(name)
        return not self.has_local_class(name) and self.imports.get(name, "java.").startswith(jdk.TYPE_ROOTS)

    def text_member(self, obj: Any) -> bool:
        """``Project.NAME`` declared as a string or boxed value: its methods are the JDK's."""
        if obj.type != "field_access":
            return False
        owner = "".join(self.text(obj.child_by_field_name("object")).split()).split(".")[-1]
        if owner in self.env or not self.has_local_class(owner):
            return False
        found = self.member_types(owner, self.text(obj.child_by_field_name("field")))
        return bool(found) and all(t in jdk.IMMUTABLE_TYPES and self._library_type(t) for t in found)

    def immutable(self, name: str) -> bool:
        found = self.types.get(name.removeprefix("this."), set())
        return bool(found) and found <= jdk.IMMUTABLE_TYPES

    # ---------------------------------------------------------------- calls
    def _jdk_receiver(self, obj: Any) -> bool:
        """The method called on ``obj`` is one the JDK (or the request) defines."""
        if obj.type in {"string_literal", "character_literal"}:
            return True
        if obj.type == "parenthesized_expression":
            return self._jdk_receiver(obj.named_children[0])
        if obj.type == "binary_expression":
            return self.text(obj.child_by_field_name("operator")) == "+"  # text or a number
        if obj.type == "cast_expression":
            return simple_type(self.text(obj.child_by_field_name("type"))) in jdk.JDK_TYPES
        if obj.type == "object_creation_expression":
            written = self.text(obj.child_by_field_name("type")).split("<")[0]
            body = any(c.type == "class_body" for c in obj.named_children)
            return not body and written.split(".")[-1] in jdk.JDK_CTORS and self.is_library(written)
        if obj.type == "array_access":
            return self._jdk_receiver(obj.child_by_field_name("array"))
        if obj.type == "method_invocation":
            inner, name = obj.child_by_field_name("object"), self.text(obj.child_by_field_name("name"))
            if inner is None:
                return False
            if inner.type == "identifier" and self.text(inner) in self.env:
                kind = self.env[self.text(inner)].kind
                if kind == "request":
                    return name in m.REQUEST_SOURCE_METHODS
                if kind == "response":
                    return name in {"getWriter", "getOutputStream"}
            if inner.type in _PATH_NODES and self.is_library(self.text(inner)):
                return name in jdk.STATIC_CALLS.get(simple_type(self.text(inner)), ())
            return name in jdk.INSTANCE_CALLS and self._jdk_receiver(inner)
        if obj.type not in {"identifier", "field_access"}:
            return False
        return self.trusted_types(obj, jdk.JDK_TYPES) or self.text_member(obj)

    def leaves_arguments(self, obj: Any, name: str) -> bool:
        """The call reads what it is handed. Judged by who receives it, not by name alone."""
        if obj is not None and obj.type in _PATH_NODES and self.is_library(self.text(obj)):
            return self.pure_call(obj, name)  # ``Collections.addAll(list, x)`` writes
        return obj is not None and name in jdk.READ_ONLY_CALLS and self._jdk_receiver(obj)

    def narrowing(self, obj: Any, name: str) -> bool:
        """A number/boolean conversion that is really the JDK's."""
        if obj is None:
            owner = self.static_imports.get(name, "")
            return name in jdk.STATIC_NARROWING.get(owner.split(".")[-1], ()) and owner.startswith("java.")
        if obj.type in _PATH_NODES and self.is_library(self.text(obj)):
            return name in jdk.STATIC_NARROWING.get(simple_type(self.text(obj)), ())
        if name in {"parseInt", "parseLong", "parseDouble", "parseFloat", "parseBoolean", "randomUUID"}:
            return False
        return self._jdk_receiver(obj)

    def pure_call(self, obj: Any, name: str) -> bool:
        """The result is made only from the receiver and arguments we can see."""
        if obj is None:
            owner = self.static_imports.get(name, "")
            return owner.startswith("java.") and name in jdk.STATIC_CALLS.get(owner.split(".")[-1], ())
        if obj.type in _PATH_NODES and self.is_library(self.text(obj)):
            return name in jdk.STATIC_CALLS.get(simple_type(self.text(obj)), ())
        # ``this.get()`` or ``child.join()`` is whatever that class makes it, not the JDK's.
        return name in jdk.INSTANCE_CALLS and self._jdk_receiver(obj)

    def escaper(self, obj: Any, name: str) -> bool:
        """``obj.name`` is the escaper of that name from a library that provides it."""
        owners = jdk.sanitizer_owners(name)
        if obj is None:
            found = self.static_imports.get(name, "").split(".")[-1]
            return found in owners and self.is_library(found)
        if obj.type == "method_invocation":
            factory = obj.child_by_field_name("object")
            made = self.text(obj.child_by_field_name("name")) == "encoder" and factory is not None
            return made and "Encoder" in owners and self.is_library(self.text(factory))
        written = self.text(obj)
        if obj.type in {"identifier", "field_access"} and self.declared(obj):
            return all(t in owners and self.is_library(t) for t in self.declared(obj))
        return "".join(written.split()).split(".")[-1] in owners and self.is_library(written)


__all__ = ["NamesMixin", "simple_type"]
