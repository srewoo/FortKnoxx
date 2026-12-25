#!/usr/bin/env python3
"""Enforce the 300-line file rule with a ratchet.

Files already over the limit are listed in ``file_size_baseline.json`` with
their current line count. CI fails when a file not in the baseline goes over
300 lines, or a baselined file grows. Shrinking is always allowed; run with
``--update`` to lower the recorded counts (it never raises them).

Usage: python scripts/check_file_sizes.py [--update]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).resolve().parent / "file_size_baseline.json"
LIMIT = 300

# Source trees the rule covers, with the suffixes that count as code.
TREES = {
    "backend": (".py",),
    "apps": (".py",),
    "frontend/src": (".js", ".jsx", ".ts", ".tsx"),
    "benchmarks/harness": (".py",),
    "benchmarks/cve_corpus": (".py",),
    "scripts": (".py",),
}
# Vendored, generated or data directories.
EXCLUDED_PARTS = {
    "venv",
    ".venv",
    ".tools",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    "alembic",
    "ui",
    "datasets",
    "fixtures",
    "contract_fixtures",
}
EXCLUDED_DIRS = ("backend/rules/fortknoxx",)  # Semgrep rule test files: one case per line by design


def _count(path: Path) -> int:
    with path.open("rb") as fh:
        return sum(1 for _ in fh)


def _excluded(rel: str) -> bool:
    parts = set(Path(rel).parts)
    return bool(parts & EXCLUDED_PARTS) or rel.startswith(EXCLUDED_DIRS)


def measure() -> dict[str, int]:
    sizes: dict[str, int] = {}
    for tree, suffixes in TREES.items():
        base = ROOT / tree
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            rel = path.relative_to(ROOT).as_posix()
            if path.suffix in suffixes and path.is_file() and not _excluded(rel):
                sizes[rel] = _count(path)
    return sizes


def check(sizes: dict[str, int], baseline: dict[str, int]) -> list[str]:
    errors = []
    for rel, lines in sorted(sizes.items()):
        allowed = baseline.get(rel, LIMIT)
        if lines > allowed:
            hint = f"baseline {allowed}" if rel in baseline else f"limit {LIMIT}"
            errors.append(f"{rel}: {lines} lines ({hint}). Split it rather than raising the baseline.")
    return errors


def updated(sizes: dict[str, int], baseline: dict[str, int]) -> dict[str, int]:
    """Lower recorded counts; drop files that are now within the limit or gone."""
    return {rel: min(old, sizes[rel]) for rel, old in baseline.items() if rel in sizes and sizes[rel] > LIMIT}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="lower baseline counts (never raises them)")
    parser.add_argument("--init", action="store_true", help="write a fresh baseline from current sizes")
    args = parser.parse_args(argv)
    sizes = measure()
    if args.init:
        BASELINE.write_text(
            json.dumps({r: n for r, n in sorted(sizes.items()) if n > LIMIT}, indent=2) + "\n"
        )
        return 0
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    if args.update:
        BASELINE.write_text(json.dumps(updated(sizes, baseline), indent=2, sort_keys=True) + "\n")
        return 0
    errors = check(sizes, baseline)
    for line in errors:
        print(line, file=sys.stderr)
    over = sum(1 for n in sizes.values() if n > LIMIT)
    print(f"{len(sizes)} files checked, {over} over {LIMIT} lines ({len(baseline)} grandfathered)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
