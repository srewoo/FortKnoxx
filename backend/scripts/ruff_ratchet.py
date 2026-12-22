#!/usr/bin/env python3
"""Ruff lint + format gate that only ever gets stricter.

The backend has a large lint backlog from before the gate existed. Instead
of a blanket ``ruff check .`` that stays red (and so gets ignored), CI
compares against ``ruff_baseline.json``:

* lint: per-file violation counts may not grow; new files must be clean.
* format: files not listed as legacy-unformatted must pass ``ruff format --check``.

``--update`` lowers the baseline after a cleanup; it never raises a count.
Run from ``backend/``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

BASELINE = Path(__file__).resolve().parent / "ruff_baseline.json"


def _ruff(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["ruff", *args], capture_output=True, text=True)  # noqa: S603,S607


def lint_counts() -> dict[str, int]:
    proc = _ruff("check", ".", "--output-format", "json", "--exit-zero")
    root = Path.cwd().resolve()
    counts: Counter[str] = Counter()
    for item in json.loads(proc.stdout or "[]"):
        counts[Path(item["filename"]).resolve().relative_to(root).as_posix()] += 1
    return dict(counts)


def unformatted() -> set[str]:
    proc = _ruff("format", "--check", ".")
    prefix = "Would reformat: "
    return {line[len(prefix) :].strip() for line in proc.stdout.splitlines() if line.startswith(prefix)}


def compare(lint: dict[str, int], fmt: set[str], baseline: dict) -> list[str]:
    allowed_lint: dict[str, int] = baseline.get("lint", {})
    allowed_fmt = set(baseline.get("unformatted", []))
    errors = [
        f"{path}: {n} ruff violations (baseline {allowed_lint.get(path, 0)}); run `ruff check {path}`"
        for path, n in sorted(lint.items())
        if n > allowed_lint.get(path, 0)
    ]
    errors += [f"{path}: not formatted; run `ruff format {path}`" for path in sorted(fmt - allowed_fmt)]
    return errors


def lowered(lint: dict[str, int], fmt: set[str], baseline: dict) -> dict:
    return {
        "lint": {p: min(n, lint[p]) for p, n in sorted(baseline.get("lint", {}).items()) if lint.get(p)},
        "unformatted": sorted(set(baseline.get("unformatted", [])) & fmt),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="lower the baseline (never raises it)")
    parser.add_argument("--init", action="store_true", help="record the current state as the baseline")
    args = parser.parse_args(argv)
    lint, fmt = lint_counts(), unformatted()
    if args.init:
        BASELINE.write_text(
            json.dumps({"lint": dict(sorted(lint.items())), "unformatted": sorted(fmt)}, indent=1) + "\n"
        )
        return 0
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    if args.update:
        BASELINE.write_text(json.dumps(lowered(lint, fmt, baseline), indent=1) + "\n")
        return 0
    errors = compare(lint, fmt, baseline)
    for line in errors:
        print(line, file=sys.stderr)
    print(
        f"ruff: {sum(lint.values())} violations in {len(lint)} files, {len(fmt)} unformatted "
        f"(baseline {sum(baseline.get('lint', {}).values())} / {len(baseline.get('unformatted', []))})"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
