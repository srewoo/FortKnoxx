"""A checkout on disk and a dependency finding for it."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from engines.triage.reach import apply_import_reachability


def checkout(root: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return str(root)


def dep(package: str, manifest: str, **extra: Any) -> dict[str, Any]:
    return {
        "package": package,
        "installed_version": "1.0.0",
        "advisory_ids": ["CVE-2026-1111"],
        "category": "vulnerable-dependency",
        "file_path": manifest,
        "severity": "high",
        **extra,
    }


def ask(root: Path, files: dict[str, str], finding: dict[str, Any]) -> dict[str, Any]:
    apply_import_reachability([finding], checkout(root, files))
    return finding["reachability"]
