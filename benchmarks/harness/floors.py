"""Hold benchmark result files to the checked-in floors.

    python -m benchmarks.harness.floors benchmarks/results/<run>/*.json

Exits 1 on any breach: a figure past its floor, a scanner the floors name that
was not measured, an unchecked soundness gate, or a failed run.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

DEFAULT_FLOORS = Path(__file__).resolve().parents[1] / "floors.yaml"
# floor key -> (metric in the result, what to call it, True when the floor is a maximum)
_LIMITS = {
    "min_recall": ("recall", "recall", False),
    "min_precision": ("precision", "precision", False),
    "max_fp_rate": ("fp_rate", "false-positive rate", True),
}


def _metric_breaches(row: dict, floor: dict) -> list[str]:
    out = []
    for key, (metric, label, is_maximum) in _LIMITS.items():
        if key not in floor:
            continue
        value, limit = row[metric], floor[key]
        if value > limit if is_maximum else value < limit:
            bound = "above the maximum" if is_maximum else "below the minimum"
            out.append(f"{label} {value:.4f} is {bound} {limit}")
    return out


def _soundness_breaches(found: dict, floor: dict) -> list[str]:
    if "max_soundness_violations" not in floor:
        return []
    if not found.get("checked"):
        return ["the soundness check did not run"]
    if found["violations"] > floor["max_soundness_violations"]:
        cases = ", ".join(found["case_ids"][:20])
        return [f"{found['violations']} soundness violation(s): {cases}"]
    return []


def check(result: dict, floors: dict) -> list[str]:
    """Every breach in one result file, as plain sentences. Empty means it holds."""
    dataset = result.get("dataset")
    if result.get("status") != "completed":
        return [f"{dataset}: the run failed: {result.get('reason') or 'no status recorded'}"]
    if dataset not in floors:
        return [f"{dataset}: no floors are set for this dataset"]
    # With repeats every run must hold, not just the last one.
    runs = (result.get("repeat") or {}).get("per_run") or [result]
    breaches: list[str] = []
    for run in runs:
        rows = {row["scanner"]: row for row in run.get("overall", [])}
        for scanner, floor in floors[dataset].items():
            if scanner not in rows:
                breaches.append(f"{dataset}: {scanner} was not measured")
                continue
            found = _metric_breaches(rows[scanner], floor)
            found += _soundness_breaches(run.get("soundness", {}), floor)
            breaches += [f"{dataset}: {scanner}: {breach}" for breach in found]
    return list(dict.fromkeys(breaches))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="benchmark-floors", description=__doc__.splitlines()[0])
    parser.add_argument("results", nargs="+", type=Path, help="result JSON files")
    parser.add_argument("--floors", type=Path, default=DEFAULT_FLOORS)
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    floors = yaml.safe_load(args.floors.read_text())
    breaches: list[str] = []
    for path in args.results:
        try:
            breaches += check(json.loads(path.read_text()), floors)
        except (OSError, json.JSONDecodeError) as exc:
            breaches.append(f"{path}: could not read the result file: {exc}")
    for breach in breaches:
        print(f"BREACH {breach}", file=sys.stderr)
    if not breaches:
        print(f"All floors hold for {len(args.results)} result file(s).")
    return 1 if breaches else 0


if __name__ == "__main__":
    raise SystemExit(main())
