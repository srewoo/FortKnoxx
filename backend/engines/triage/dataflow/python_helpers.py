"""What a name or callee means in one scope: project helper, constant or other."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .python_expr import ExprMixin
from .python_module import Binding, Module, Scope, module_part, walk
from .python_project import PyProject, constant_node
from .values import Val


@dataclass(frozen=True)
class Helper:
    module: Module
    node: Any  # function_definition


UNRESOLVED = Helper(None, None)  # type: ignore[arg-type]  # project code we cannot follow


class _Literal(ExprMixin):
    def __init__(self, source: bytes) -> None:
        self.src, self.env, self.imports = source, {}, {}


class Resolver:
    """Names as seen from ``module``, inside a function binding ``local``."""

    def __init__(self, project: PyProject, module: Module, local: Scope | None = None) -> None:
        self.project = project
        self.module = module
        self.local = local or Scope()

    # ---------------------------------------------------------------- callees
    def callee(self, written: str) -> Helper | None:
        """``None``: not project code. ``UNRESOLVED``: project code, opaque."""
        head, *rest = written.split(".")
        local = self.local.bindings.get(head)
        if local:
            return self._local_callee(local, rest)
        found = self.module.scope.bindings.get(head)
        if not found:
            stars = self.module.scope.stars
            shadowed = not rest and any(self.project.is_local(*s) for s in stars)
            return UNRESOLVED if shadowed or (not rest and head in self.project.rebound) else None
        if self._overridden(head):
            return UNRESOLVED
        binding = self.module.scope.single(head)
        if binding is None:
            external = all(self._external(b) for b in found)
            return None if external else UNRESOLVED
        if binding.kind in {"import", "from"}:
            return self._imported(binding, rest)
        if binding.kind == "def" and not rest:
            return self._function(self.module, head)
        return None if rest and binding.kind in {"assign", "other", "class"} else UNRESOLVED

    def _overridden(self, head: str) -> bool:
        """A star import, or a ``global`` elsewhere, may have replaced ``head``."""
        found = self.module.scope.bindings.get(head, [])
        imported = any(b.kind in {"import", "from"} for b in found)
        if imported and head in self.project.rebound:
            return True
        first = min((b.node.start_byte for b in found), default=0)
        return any(
            self.project.is_local(*module_part(star)) or star.parent.start_byte > first
            for star in self._stars
        )

    @property
    def _stars(self) -> list[Any]:
        """module_name nodes of the top-level and nested star imports."""
        return [
            node.parent.child_by_field_name("module_name")
            for node in walk(self.module.root)
            if node.type == "wildcard_import"
        ]

    def _external(self, binding: Binding) -> bool:
        return binding.kind in {"import", "from"} and not self.project.is_local(binding.module, binding.level)

    def _local_callee(self, found: list[Binding], rest: list[str]) -> Helper | None:
        if all(self._external(b) for b in found):
            return None
        if rest and not any(b.kind in {"import", "from"} for b in found):
            return None  # a method on a local value
        return UNRESOLVED

    def _imported(self, binding: Binding, rest: list[str]) -> Helper | None:
        if not self.project.is_local(binding.module, binding.level):
            return UNRESOLVED if rest and rest[-1] in self.project.rebound else None
        owner, name = self._owner(binding, rest)
        return UNRESOLVED if owner is None else self._function(owner, name)

    def _function(self, module: Module, name: str) -> Helper:
        found = self.project.symbol(module, name)
        if found is None or found[1].kind != "def":
            return UNRESOLVED
        return Helper(found[0], found[1].node)

    def _owner(self, binding: Binding, rest: list[str]) -> tuple[Module | None, str]:
        """``(module that should define the symbol, symbol name)`` for an import."""
        origin, project = self.module.path, self.project
        if binding.kind == "import":
            if not rest:
                return None, ""
            dotted = ".".join([binding.module, *rest[:-1]])
            return project.import_module(origin, dotted), rest[-1]
        sub = f"{binding.module}.{binding.name}" if binding.module else binding.name
        if rest:  # ``from pkg import mod`` then ``mod.f``
            dotted = ".".join([sub, *rest[:-1]])
            target = project.import_module(origin, dotted, binding.level)
            return (target if self._submodule_only(binding) else None), rest[-1]
        return project.import_module(origin, binding.module, binding.level), binding.name

    def _submodule_only(self, binding: Binding) -> bool:
        """The package does not itself define the name we read as a submodule."""
        path = self.project.resolve(self.module.path, binding.module, binding.level)
        if path is None:  # namespace package or bare ``from . import x``
            return True
        package = self.project.module(path)
        return package is not None and binding.name not in package.scope.bindings

    # -------------------------------------------------------------- constants
    def constant(self, written: str) -> Val | None:
        """Value of a never-rebound literal constant named ``written``, else ``None``."""
        head, *rest = written.split(".")
        if self.local.bindings.get(head) or self._overridden(head):
            return None
        binding = self.module.scope.single(head)
        if binding is None:
            return None
        if binding.kind == "assign" and not rest:
            return self._literal(self.module, head)
        if binding.kind not in {"import", "from"} or not self.project.is_local(binding.module, binding.level):
            return None
        owner, name = self._owner(binding, rest)
        return None if owner is None else self._literal(owner, name)

    def _literal(self, module: Module, name: str) -> Val | None:
        found = self.project.symbol(module, name)
        node = constant_node(found[1]) if found is not None else None
        return None if node is None else _Literal(found[0].source).eval(node)
