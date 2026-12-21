"""Repository walking: which files are application source worth reading."""

from __future__ import annotations

import os
import re
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git", "node_modules", "venv", ".venv", "env", "vendor", "dist", "build", "target",
        "out", ".next", ".nuxt", ".svelte-kit", ".gradle", ".idea", "__pycache__",
        "site-packages", "coverage", "test", "tests", "__tests__", "__mocks__", "spec",
        "specs", "e2e", "cypress", "testdata", "bower_components",
    }
)
_TEST_FILE = re.compile(
    r"(\.(test|spec)\.[a-z]+$)|(^test_.*\.py$)|(_test\.(py|go)$)|(^conftest\.py$)|"
    r"((Test|Tests|IT)\.(java|kt)$)|(\.d\.ts$)|(\.min\.js$)"
)
MAX_BYTES = 2_000_000


class RepoFiles:
    """Lazy, cached view of the source files under ``root``."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self._all: list[str] = []
        self._set: set[str] = set()
        self._cache: dict[str, str] = {}
        self._walk()

    def _walk(self) -> None:
        for base, dirs, names in os.walk(self.root):
            dirs[:] = sorted(
                d for d in dirs if d not in SKIP_DIRS and not (Path(base, d) / "pyvenv.cfg").exists()
            )
            for name in sorted(names):
                if _TEST_FILE.search(name):
                    continue
                rel = Path(base, name).relative_to(self.root).as_posix()
                self._all.append(rel)
        self._set = set(self._all)

    def list(self, suffixes: tuple[str, ...]) -> list[str]:
        return [p for p in self._all if p.endswith(suffixes)]

    def has(self, rel: str) -> bool:
        return rel in self._set

    def read(self, rel: str) -> str:
        if rel not in self._cache:
            path = self.root / rel
            try:
                if path.stat().st_size > MAX_BYTES:
                    self._cache[rel] = ""
                else:
                    self._cache[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._cache[rel] = ""
        return self._cache[rel]
