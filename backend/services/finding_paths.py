"""One spelling for every file path, so findings about the same file can be compared.

Scanners report ``/tmp/clone/src/a.go``, ``/private/tmp/clone/src/a.go`` or
``src/a.go`` for one file. The checkout is deleted after the scan, so only the
path inside the repository means anything to a reader.
"""

from __future__ import annotations

import os
from typing import Any


def relative_path(path: str, repo_path: str) -> str:
    """``path`` relative to the checkout; unchanged if it isn't a file inside it."""
    if not path or "://" in path:
        return path
    for root in dict.fromkeys((repo_path, os.path.realpath(repo_path), os.path.abspath(repo_path))):
        root = root.rstrip("/")
        for candidate in (path, os.path.realpath(path) if path.startswith("/") else path):
            if candidate.startswith(root + "/"):
                return os.path.normpath(candidate[len(root) + 1 :])
    return path[2:] if path.startswith("./") else path


def normalise_paths(findings: list[dict[str, Any]], repo_path: str) -> list[dict[str, Any]]:
    """Rewrite ``file_path`` in place and return the list."""
    for finding in findings:
        finding["file_path"] = relative_path(str(finding.get("file_path") or ""), repo_path) or "unknown"
    return findings
