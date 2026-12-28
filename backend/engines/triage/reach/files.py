"""Which source files to read, and which of them are test code."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "bower_components", "site-packages", "__pycache__",
        ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt", ".svelte-kit",
        ".gradle", ".idea", ".cache", "coverage", ".yarn", "dist", "build", "out", "target",
    }
)  # fmt: skip
_TEST_DIRS = frozenset(
    {
        "test",
        "tests",
        "testing",
        "__tests__",
        "__mocks__",
        "spec",
        "specs",
        "e2e",
        "cypress",
        "testdata",
        "fixtures",
    }
)
_TEST_FILE = re.compile(
    r"(\.(test|spec|stories)\.[cm]?[jt]sx?$)|(^test_.*\.py$)|(_test\.py$)|(^conftest\.py$)|(^(jest|vitest|karma|playwright)\.)"
)
MAX_FILES = 20_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 300_000_000


def is_test(rel: str) -> bool:
    parts = rel.split("/")
    return any(p.lower() in _TEST_DIRS for p in parts[:-1]) or bool(_TEST_FILE.search(parts[-1]))


@dataclass
class Walk:
    """What was read, and what could not be."""

    unread: list[str] = field(default_factory=list)  # too large, unreadable or unparsable
    truncated: bool = False  # the repository is larger than the limits
    files: int = 0
    _bytes: int = 0

    def source(self, root: str, suffixes: tuple[str, ...]) -> Iterator[tuple[str, str]]:
        """``(relative path, text)`` of each file with one of ``suffixes``."""
        base = Path(root).resolve()
        for folder, dirs, names in os.walk(base):
            dirs[:] = sorted(
                d for d in dirs if d not in SKIP_DIRS and not (Path(folder, d) / "pyvenv.cfg").exists()
            )
            for name in sorted(names):
                if not name.endswith(suffixes) or name.endswith((".min.js", ".d.ts")):
                    continue  # bundles and declaration files are not the project's own code
                path = Path(folder, name)
                rel = path.relative_to(base).as_posix()
                if self.files >= MAX_FILES or self._bytes >= MAX_TOTAL_BYTES:
                    self.truncated = True
                    return
                text = self._read(path, rel)
                if text is not None:
                    self.files += 1
                    yield rel, text

    def _read(self, path: Path, rel: str) -> str | None:
        try:
            if path.is_symlink() or not path.is_file():
                return None  # a link can point outside the checkout
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                self.unread.append(rel)
                return None
            self._bytes += size
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            self.unread.append(rel)
            return None
