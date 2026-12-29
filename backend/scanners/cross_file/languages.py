"""Which files of which language the repository has."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from .command import EXCLUDED

SUPPORTED = {
    "java": (".java",),
    "python": (".py",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
}
_OTHERS = {
    ".go": "Go",
    ".kt": "Kotlin",
    ".cs": "C#",
    ".php": "PHP",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".scala": "Scala",
    ".swift": "Swift",
    ".c": "C/C++",
    ".cpp": "C/C++",
}


def _files(root: Path) -> Iterator[Path]:
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in EXCLUDED)
        for name in sorted(names):
            path = Path(folder, name)
            if not path.is_symlink():  # the engine does not follow them either
                yield path


def present(root: Path) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in _files(root):
        for language, suffixes in SUPPORTED.items():
            if path.suffix in suffixes:
                found.setdefault(language, []).append(path.relative_to(root).as_posix())
    return found


def uncovered(root: Path) -> list[str]:
    return sorted({_OTHERS[path.suffix] for path in _files(root) if path.suffix in _OTHERS})
