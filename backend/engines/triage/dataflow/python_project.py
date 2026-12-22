"""Cross-file index for the Python verifier: module resolution and symbols.

Only files inside the scanned checkout are read; symlinks, virtualenvs and
installed packages are never followed. Anything ambiguous (two candidate
modules, conditional or repeated definitions, names rebound elsewhere)
resolves to ``None``, which the caller treats as unknown.
"""

from __future__ import annotations

import logging
import os
import sys
from functools import cached_property
from pathlib import Path
from typing import Any

from .python_module import Binding, Module
from .python_rebinds import scan_source

logger = logging.getLogger(__name__)

_MAX_FILE_BYTES = 512 * 1024
_MAX_SCAN_BYTES = 4 * 1024 * 1024
_MAX_SCAN_FILES = 4000
_MAX_PARSED = 100
_VENDORED = frozenset({"venv", ".venv", "node_modules", "site-packages", "dist-packages", ".git", ".tox"})
_LITERALS = frozenset({"string", "concatenated_string", "integer", "float", "true", "false", "none"})


def _is_test(parts: tuple[str, ...]) -> bool:
    name = parts[-1]
    in_tests = any(p in {"test", "tests"} for p in parts[:-1])
    return in_tests or name == "conftest" or name.startswith("test_") or name.endswith("_test")


def is_literal(node: Any) -> bool:
    if node is None or node.type not in _LITERALS:
        return False
    if node.type == "concatenated_string":
        return all(is_literal(c) for c in node.named_children)
    return not any(c.type == "interpolation" for c in node.named_children)


class PyProject:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self._modules: dict[Path, Module | None] = {}
        self._files: list[tuple[str, ...]] = []

    # ------------------------------------------------------- checkout-wide facts
    @cached_property
    def _index(self) -> tuple[frozenset[str], frozenset[str], bool]:
        """``(importable top names, rebound names, blind)``; fills ``_files``."""
        tops: set[str] = set()
        rebound: set[str] = set()
        blind, count = False, 0
        for folder, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in _VENDORED and not Path(folder, d, "pyvenv.cfg").exists()]
            tops.update(dirs)
            for name in files:
                path = Path(folder, name)
                if not name.endswith(".py") or path.is_symlink():
                    continue
                tops.add(path.stem)
                parts = path.relative_to(self.root).with_suffix("").parts
                self._files.append(parts)
                if _is_test(parts):
                    continue  # test doubles never run in the scanned application
                count += 1
                if count > _MAX_SCAN_FILES:
                    return frozenset(tops), frozenset(rebound), True
                names, unsure = self._scan(path)
                rebound |= names
                blind = blind or unsure
        return frozenset(tops), frozenset(rebound), blind

    def _scan(self, path: Path) -> tuple[set[str], bool]:
        from .python_verifier import _parser  # lazy: the verifier imports the flow

        try:
            if path.stat().st_size > _MAX_SCAN_BYTES:
                return set(), True
            source = path.read_bytes()
        except OSError:
            logger.warning("could not scan %s for rebinds", path.name)
            return set(), True
        return scan_source(source, _parser().parse(source).root_node)

    @property
    def rebound(self) -> frozenset[str]:
        return self._index[1]

    @property
    def blind(self) -> bool:
        return self._index[2]

    def is_local(self, module: str, level: int = 0) -> bool:
        """Could ``module`` be code from this checkout?"""
        return level > 0 or module.split(".")[0] in self._index[0]

    # ------------------------------------------------------------- resolution
    def contains(self, path: Path) -> bool:
        """A real (non-symlinked), non-vendored path inside the checkout."""
        try:
            if path.resolve() != path or not path.is_relative_to(self.root):
                return False
        except OSError:
            return False
        return not _VENDORED.intersection(path.relative_to(self.root).parts)

    def _bases(self, origin: Path, level: int) -> list[Path]:
        if level:
            base = origin.parent
            for _ in range(level - 1):
                base = base.parent
            return [base] if base.is_relative_to(self.root) else []
        ancestors = [p for p in origin.parents if p.is_relative_to(self.root)]
        return [*ancestors, self.root / "src"]

    def _collides(self, parts: list[str]) -> bool:
        """Two places in the checkout answer to this absolute module name."""
        if self._index[2]:
            return True
        wanted = (tuple(parts), (*parts, "__init__"))
        return sum(f[-len(w) :] == w for f in self._files for w in wanted) > 1

    def resolve(self, origin: Path, module: str, level: int = 0) -> Path | None:
        parts = module.split(".") if module else []
        if not level and (not parts or parts[0] in sys.stdlib_module_names):
            return None
        found: set[Path] = set()
        for base in self._bases(origin, level):
            target = base.joinpath(*parts)
            options = [target / "__init__.py"]
            if parts:
                options.append(target.with_name(target.name + ".py"))
            found.update(p for p in options if p.is_file() or p.is_symlink())
        if len(found) != 1 or (not level and self._collides(parts)):
            return None
        path = found.pop()
        return path if self.contains(path) else None

    def module(self, path: Path) -> Module | None:
        if path not in self._modules:
            if len(self._modules) >= _MAX_PARSED:
                return None
            self._modules[path] = self._load(path)
        return self._modules[path]

    def _load(self, path: Path) -> Module | None:
        from .python_verifier import _parser

        try:
            if not self.contains(path) or path.stat().st_size > _MAX_FILE_BYTES:
                return None
            source = path.read_bytes()
        except OSError:
            logger.warning("could not read imported module %s", path.name)
            return None
        root = _parser().parse(source).root_node
        return None if root.has_error else Module(path, source, root)

    def import_module(self, origin: Path, module: str, level: int = 0) -> Module | None:
        """A module, unless its parent package binds the same name to something else."""
        path = self.resolve(origin, module, level)
        if path is None:
            return None
        leaf = path.parent.name if path.name == "__init__.py" else path.stem
        folder = path.parent.parent if path.name == "__init__.py" else path.parent
        init = folder / "__init__.py"
        if module and init != path and init.is_file():
            package = self.module(init)
            if package is None or leaf in package.scope.bindings or package.scope.stars:
                return None
        return self.module(path)

    # ---------------------------------------------------------------- symbols
    def symbol(self, module: Module, name: str, hop: int = 0) -> tuple[Module, Binding] | None:
        """The single definition behind ``module.name`` (one ``__init__`` re-export)."""
        if self.blind or module.dynamic or module.scope.stars or name in self.rebound:
            return None
        binding = module.scope.single(name)
        if binding is None:
            return None
        if binding.kind == "from":
            if hop or module.path.name != "__init__.py":
                return None
            target = self.import_module(module.path, binding.module, binding.level)
            return None if target is None else self.symbol(target, binding.name, 1)
        return module, binding


def constant_node(binding: Binding) -> Any:
    """The literal behind a plain ``NAME = <literal>``, else ``None``."""
    if binding.kind != "assign":
        return None
    left = binding.node.child_by_field_name("left")
    right = binding.node.child_by_field_name("right")
    chained = binding.node.parent is not None and binding.node.parent.type == "assignment"
    return right if left.type == "identifier" and not chained and is_literal(right) else None
