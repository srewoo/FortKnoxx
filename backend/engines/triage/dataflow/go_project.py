"""Cross-file helper resolution for Go (same package and in-module packages).

Bounded in depth, call count and package size; never reads outside the
checkout. Anything it cannot prove (cycles, duplicates, ``defer``, unmodelled
code) resolves to ``None`` / ``False``, which the caller treats as unknown.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from dataclasses import field as dc_field
from functools import cached_property
from pathlib import Path
from typing import Any

from .go_flow import GoFlow
from .go_model import OPEN_HOST, RISKY_HTML
from .go_nodes import field, named, text, walk
from .go_package_vars import constant_text, is_constant_name
from .go_values import Val, doubtful, join
from .go_verifier import parse_go
from .values import Taint

logger = logging.getLogger(__name__)

_MAX_DEPTH = 3
_MAX_CALLS = 60
_MAX_PACKAGE_FILES = 60
_MAX_FILE_BYTES = 512 * 1024


@dataclass
class Package:
    roots: list[tuple[str, Any]]  # (file name, syntax root)

    @cached_property
    def functions(self) -> dict[str, list[tuple[Any, Any]]]:
        out: dict[str, list[tuple[Any, Any]]] = {}
        for name, root in self.roots:
            if name.endswith("_test.go"):
                continue
            for node in named(root):
                if node.type == "function_declaration":
                    out.setdefault(text(field(node, "name")), []).append((node, root))
        return out

    @cached_property
    def literals(self) -> list[str]:
        kinds = {"interpreted_string_literal", "raw_string_literal"}
        return [text(n)[1:-1] for _, root in self.roots for n in walk(root) if n.type in kinds]


class GoProject:
    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self._packages: dict[Path, Package | None] = {}

    def _inside(self, path: Path) -> bool:
        return path.resolve().is_relative_to(self.root)

    def package(self, directory: Path) -> Package | None:
        if directory not in self._packages:
            self._packages[directory] = self._load(directory)
        return self._packages[directory]

    def _load(self, directory: Path) -> Package | None:
        if not self._inside(directory) or not directory.is_dir():
            return None
        files = sorted(p for p in directory.glob("*.go") if p.is_file() and self._inside(p))
        if not files or len(files) > _MAX_PACKAGE_FILES:
            return None
        roots = []
        for path in files:
            if path.stat().st_size > _MAX_FILE_BYTES:
                return None
            root = parse_go(path.read_bytes())
            if root.has_error:
                return None
            roots.append((path.name, root))
        return Package(roots)

    def module_of(self, directory: Path) -> tuple[Path, str] | None:
        """The nearest ``go.mod`` at or above ``directory``, inside the checkout."""
        current = directory.resolve()
        while self._inside(current):
            manifest = current / "go.mod"
            if manifest.is_file() and self._inside(manifest):
                for line in manifest.read_text(errors="replace").splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[0] == "module":
                        return current, parts[1].strip('"')
                return None
            if current == self.root:
                return None
            current = current.parent
        return None

    def import_dir(self, from_dir: Path, import_path: str) -> Path | None:
        module = self.module_of(from_dir)
        if module is None or not import_path.startswith(module[1] + "/"):
            return None
        target = (module[0] / import_path[len(module[1]) + 1 :]).resolve()
        owner = self.module_of(target) if target.is_dir() else None
        return target if owner is not None and owner[0] == module[0] else None

    def resolver(self, path: Path, family: str) -> Resolver:
        return Resolver(self, Path(path).resolve().parent, family)


@dataclass
class Resolver:
    """Lookups as seen from one package directory."""

    project: GoProject
    directory: Path
    family: str
    stack: tuple[tuple[Path, str], ...] = ()
    budget: list[int] = dc_field(default_factory=lambda: [_MAX_CALLS])

    def constant(self, name: str) -> bool:
        package = self.project.package(self.directory)
        return package is not None and is_constant_name(package.roots, name)

    def constant_text(self, name: str) -> str | None:
        package = self.project.package(self.directory)
        return constant_text(package.roots, name) if package is not None else None

    def markup_flags(self, imports: dict[str, str]) -> tuple[bool, bool]:
        """(risky HTML context, open URL host) in this package or ones it imports."""
        literals: list[str] = []
        for directory in [self.directory, *self._imported(imports)]:
            package = self.project.package(directory)
            literals += package.literals if package is not None else []
        return (
            any(RISKY_HTML.search(t) for t in literals),
            any(OPEN_HOST.search(t) for t in literals),
        )

    def _imported(self, imports: dict[str, str]) -> list[Path]:
        found = (self.project.import_dir(self.directory, path) for path in imports.values())
        return [d for d in found if d is not None]

    def _find(self, name: str) -> tuple[Path, Any, Any] | None:
        directory, short = self.directory, name
        if "." in name:
            import_path, short = name.rsplit(".", 1)
            directory = self.project.import_dir(self.directory, import_path)
            if not short[:1].isupper():
                return None
        package = self.project.package(directory) if directory is not None else None
        found = package.functions.get(short, []) if package is not None else []
        return (directory, *found[0]) if len(found) == 1 else None

    def call(self, caller: GoFlow, node: Any, name: str, args: list[Val]) -> Val | None:
        found = self._find(name)
        if found is None or len(self.stack) >= _MAX_DEPTH or self.budget[0] <= 0:
            return None
        directory, fn, root = found
        key = (directory, text(field(fn, "name")))
        if key in self.stack or not _summarisable(fn, args):
            return None
        self.budget[0] -= 1
        child = Resolver(self.project, directory, self.family, (*self.stack, key), self.budget)
        # Target the whole helper so that its own sinks are judged too.
        flow = GoFlow(root, self.family, fn.start_point[0], fn.end_point[0], resolver=child)
        args = _inherit_context(caller, flow, args)
        try:
            flow.run_function(fn, args)
        except RecursionError:
            return None
        dangerous = max(flow.sink_taints, default=Taint.CLEAN) != Taint.CLEAN
        if dangerous and caller.in_target(node):
            caller.uncertain = True  # the flagged line runs a sink inside the helper
        if flow.uncertain or flow.dot_import:
            return None
        return _joined_returns(flow.returns)


def _summarisable(fn: Any, args: list[Val]) -> bool:
    """Fixed arity and no ``defer`` (which can rewrite a result after ``return``)."""
    params = named(field(fn, "parameters"))
    if any(p.type == "variadic_parameter_declaration" for p in params):
        return False
    count = sum(len(p.children_by_field_name("name")) for p in params)
    if count != len(args) or any(a.elems for a in args):
        return False
    return not any(n.type == "defer_statement" for n in walk(fn))


def _inherit_context(caller: GoFlow, callee: GoFlow, args: list[Val]) -> list[Val]:
    """Escaping done by the caller does not hold if the callee's markup is riskier."""
    lost = (callee.risky_html and not caller.risky_html) or (callee.open_host and not caller.open_host)
    callee.risky_html |= caller.risky_html
    callee.open_host |= caller.open_host
    if not lost:
        return args
    return [doubtful(a.raw) if a.raw != Taint.CLEAN else a for a in args]


def _joined_returns(returns: list[list[Val]]) -> Val | None:
    if not returns or len({len(r) for r in returns}) != 1 or not returns[0]:
        return None
    columns = list(returns[0])
    for row in returns[1:]:
        columns = [join(a, b) for a, b in zip(columns, row, strict=True)]
    if len(columns) == 1:
        return columns[0]
    worst = Taint(max(c.stored() for c in columns))
    return Val(taint=worst, elems=tuple(columns))
