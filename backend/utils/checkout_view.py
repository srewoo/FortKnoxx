"""A private copy of a checkout without the files a tool must never read.

Some tools load configuration from the folder they scan and offer no flag to
stop it. They get this copy instead. It is a copy, not the checkout with files
deleted, because other scanners still have to see those files.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def private_dir(prefix: str) -> Iterator[str]:
    """A directory outside any checkout, for configuration and reports FortKnoxx writes."""
    with tempfile.TemporaryDirectory(prefix=f"fkx-{prefix}-") as work:
        yield os.path.realpath(work)


def write_new(path: str, content: str) -> str:
    """Create ``path``; never follows a link or reuses a file that is already there."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def _link_inside(source: Path, root: Path, target: Path, keep: Callable[[str], bool]) -> None:
    real = Path(os.path.realpath(source))
    if not real.is_relative_to(root) or not keep(real.relative_to(root).as_posix()):
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    copy_root = target.parents[len(source.relative_to(root).parts) - 1]
    target.symlink_to(os.path.relpath(copy_root / real.relative_to(root), target.parent))


def copy_checkout(repo_path: str, destination: str, keep: Callable[[str], bool]) -> None:
    """Copy the files for which ``keep(relative/posix/path)`` is true, without ``.git``.

    Links that stay inside the checkout stay links; all others are left out.
    """
    root = Path(os.path.realpath(repo_path))
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in [*files, *(d for d in dirs if os.path.islink(os.path.join(folder, d)))]:
            source = Path(folder) / name
            relative = source.relative_to(root).as_posix()
            if not keep(relative):
                continue
            target = Path(destination) / relative
            if source.is_symlink():
                _link_inside(source, root, target, keep)
            elif source.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)


@contextmanager
def checkout_view(repo_path: str, keep: Callable[[str], bool]) -> Iterator[str]:
    """The path of a temporary copy of ``repo_path`` holding only what ``keep`` accepts."""
    with private_dir("view") as work:
        copy_checkout(repo_path, work, keep)
        yield work


def without_names(*names: str) -> Callable[[str], bool]:
    """Keep everything except files with these names, however they are capitalised.

    Case matters because macOS and Windows open ``.Checkov.yaml`` as ``.checkov.yaml``.
    """
    refused = frozenset(name.lower() for name in names)
    return lambda relative: relative.rsplit("/", 1)[-1].lower() not in refused
