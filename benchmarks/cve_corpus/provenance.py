"""Which FortKnoxx code and rules a run measured, so figures can be told apart."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
#: What decides a finding, besides the registry packs recorded by name.
PRODUCT_CODE = ("backend/engines/sast_config.py", "backend/engines/triage", "benchmarks/harness/scanners.py")
#: What judges a finding. Only its Python files: saved results and the manifest live there too.
SCORER_DIR = Path(__file__).resolve().parent


def _files(path: Path) -> list[tuple[str, Path]]:
    if path.is_file():
        return [(path.name, path)]
    return [
        (file.relative_to(path).as_posix(), file)
        for file in sorted(path.rglob("*"))
        if file.is_file() and "__pycache__" not in file.parts
    ]


def content_hash(paths: Iterable[Path]) -> str:
    """Names inside each path count, where the path itself lives does not."""
    digest = hashlib.sha256()
    for path in paths:
        for name, file in _files(path):
            digest.update(f"{path.name}/{name}\0".encode())
            digest.update(hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def _git(*args: str) -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, timeout=120, check=True
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip()


def code_revision(configs: Iterable[str]) -> dict[str, str | bool | None]:
    """``git_commit`` and ``git_dirty`` are None where git cannot tell; the hash always can."""
    own = [Path(c) for c in configs if Path(c).exists()]
    status = _git("status", "--porcelain")
    return {
        "git_commit": _git("rev-parse", "--verify", "HEAD"),
        "git_dirty": None if status is None else bool(status),
        "scanner_code": content_hash([*(REPO_ROOT / p for p in PRODUCT_CODE), *own]),
        "scorer_code": content_hash(sorted(SCORER_DIR.glob("*.py"))),
    }
