"""Project-wide index of Java classes for cross-file dataflow.

Maps a class's simple name to the file and method nodes that define it, so a
call like ``(new Foo_51b()).badSink(data)`` can be followed into another
file. Parsing is done once per file with tree-sitter (fast, error tolerant).
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MAX_FILE_BYTES = 512 * 1024
_SKIP_DIRS = {".git", "node_modules", "build", "target", "out", ".gradle", ".idea", "vendor"}


@dataclass
class ParsedFile:
    path: str
    src: bytes
    root: Any


@dataclass
class _ClassInfo:
    file: ParsedFile
    methods: dict[str, list[Any]] = field(default_factory=dict)


def _parser():
    from .verifier import _parser as shared

    return shared()


def iter_java_files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*.java")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size <= _MAX_FILE_BYTES:
                yield path
        except OSError:
            continue


class ProjectIndex:
    def __init__(self) -> None:
        self.files: list[ParsedFile] = []
        self._by_path: dict[str, ParsedFile] = {}
        self._contexts: dict[str, tuple] = {}
        self._classes: dict[str, _ClassInfo] = {}
        self._ambiguous: set[str] = set()
        self._method_names: set[str] = set()
        # callee name -> [(caller method, caller path, qualifier kind, qualifier)]
        # kind: "self" (unqualified/this: same file), "class" (new X()/X.m: class X),
        # "var" (receiver of unknown type).
        self._callers: dict[str, list[tuple[Any, str, str, str]]] = {}

    @classmethod
    def build(cls, root: Path, files: list[Path] | None = None) -> ProjectIndex:
        index = cls()
        for path in files if files is not None else iter_java_files(root):
            try:
                src = path.read_bytes()
            except OSError:
                continue
            index.add(ParsedFile(str(path), src, _parser().parse(src).root_node))
        return index

    def add(self, parsed: ParsedFile) -> None:
        self.files.append(parsed)
        self._by_path[parsed.path] = parsed
        stack = [(parsed.root, None)]
        while stack:
            node, owner = stack.pop()
            if node.type in {"class_declaration", "enum_declaration", "record_declaration"}:
                name_node = node.child_by_field_name("name")
                name = parsed.src[name_node.start_byte : name_node.end_byte].decode("utf-8", "replace")
                if name in self._classes and self._classes[name].file.path != parsed.path:
                    self._ambiguous.add(name)  # same simple name in two files: don't guess
                owner = self._classes.setdefault(name, _ClassInfo(parsed))
            elif node.type in {"method_declaration", "constructor_declaration"} and owner is not None:
                name_node = node.child_by_field_name("name")
                mname = parsed.src[name_node.start_byte : name_node.end_byte].decode("utf-8", "replace")
                owner.methods.setdefault(mname, []).append(node)
                self._method_names.add(mname)
                self._index_calls(node, parsed)
            stack.extend((c, owner) for c in node.named_children)

    def has_class(self, name: str) -> bool:
        return name in self._classes and name not in self._ambiguous

    def methods(self, cls: str, name: str) -> list[tuple[Any, bytes, str]]:
        if not self.has_class(cls):
            return []
        info = self._classes[cls]
        return [(m, info.file.src, info.file.path) for m in info.methods.get(name, [])]

    def defines_method(self, name: str) -> bool:
        return name in self._method_names

    def constant_field(self, cls: str, name: str) -> Any | None:
        """Compile-time constant ``cls.name``, or None."""
        if not self.has_class(cls):
            return None
        from .java_flow import JavaFlow

        context = self.context_for(self._classes[cls].file.path)
        return context[JavaFlow._CTX_FIELDS.index("field_consts")].get(name)

    def mutable_fields(self, cls: str) -> set[str]:
        """Fields without ``final`` in the file of ``cls``."""
        if not self.has_class(cls):
            return set()
        from .java_flow import JavaFlow

        return self.context_for(self._classes[cls].file.path)[JavaFlow._CTX_FIELDS.index("mutable_fields")]

    def fixed_fields(self, cls: str) -> set[str]:
        """``static final`` values and enum constants in the file of ``cls``."""
        if not self.has_class(cls):
            return set()
        from .java_flow import JavaFlow

        return self.context_for(self._classes[cls].file.path)[JavaFlow._CTX_FIELDS.index("fixed_fields")]

    def declared_types(self, cls: str, name: str) -> set[str]:
        """Declared types of ``name`` anywhere in the file of ``cls``."""
        if not self.has_class(cls):
            return set()
        from .java_flow import JavaFlow

        context = self.context_for(self._classes[cls].file.path)
        return context[JavaFlow._CTX_FIELDS.index("types")].get(name, set())

    def context_for(self, path: str) -> tuple:
        """Per-file analysis context (methods, classes, constant fields), cached."""
        if path not in self._contexts:
            from .java_flow import JavaFlow

            parsed = self._by_path[path]
            flow = JavaFlow(parsed.src, parsed.root, -1, "", project=self, path=path)
            self._contexts[path] = flow.file_context()
        return self._contexts[path]

    def open_context(self, path: str, context: tuple) -> None:
        """Known before its constants are worked out: they can lead back to this same file.

        A constant asked for too early is simply not there yet, which reads as unknown.
        """
        self._contexts.setdefault(path, context)

    def _index_calls(self, method: Any, parsed: ParsedFile) -> None:
        def text(node: Any) -> str:
            return parsed.src[node.start_byte : node.end_byte].decode("utf-8", "replace")

        stack = list(method.named_children)
        while stack:
            n = stack.pop()
            if n.type == "method_invocation":
                obj = n.child_by_field_name("object")
                if obj is None or obj.type == "this":
                    qual = ("self", parsed.path)
                elif obj.type == "object_creation_expression":
                    qual = ("class", text(obj.child_by_field_name("type")).split("<")[0].split(".")[-1])
                elif (
                    obj.type in {"identifier", "field_access", "scoped_identifier"}
                    and text(obj).split(".")[-1][:1].isupper()
                ):
                    qual = ("class", text(obj).split(".")[-1])
                else:
                    qual = ("var", "")
                self._callers.setdefault(text(n.child_by_field_name("name")), []).append(
                    (method, parsed.path, *qual)
                )
            stack.extend(n.named_children)

    def callers_of(
        self, name: str, path: str, cls: str | None, *, max_untyped: int = 25
    ) -> tuple[list[tuple[Any, str]], bool]:
        """Callers that can reach ``cls.name`` defined in ``path``.

        Returns ``(callers, open_world)``; ``open_world`` is True when untyped
        calls of that name are too many to follow, so the caller should also
        analyse the method with unknown parameters (fail open).
        """
        precise, untyped = [], []
        for meth, cpath, kind, qual in self._callers.get(name, []):
            if (kind == "self" and qual == path) or (kind == "class" and qual == cls):
                precise.append((meth, cpath))
            elif kind == "var":
                untyped.append((meth, cpath))
        if len(untyped) > max_untyped:
            return precise, True
        return precise + untyped, False

    def class_of(self, path: str, method: Any) -> str | None:
        node = method.parent
        while node is not None and node.type not in {
            "class_declaration",
            "enum_declaration",
            "record_declaration",
        }:
            node = node.parent
        if node is None:
            return None
        name = node.child_by_field_name("name")
        src = self._by_path[path].src
        return src[name.start_byte : name.end_byte].decode("utf-8", "replace")

    def all_methods(self) -> list[tuple[Any, str]]:
        return [
            (m, info.file.path) for info in self._classes.values() for ms in info.methods.values() for m in ms
        ]

    def has_file(self, path: str) -> bool:
        return path in self._by_path
