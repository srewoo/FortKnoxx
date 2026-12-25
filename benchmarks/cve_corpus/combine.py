"""Add up several runs over the same corpus and tools.

    backend/venv/bin/python -m benchmarks.cve_corpus.combine <run dir>... --output <dir>

For rerunning entries whose scan failed, or scanning a language at a time. A
later run can only fill in a commit that has no figure yet, so rerunning until a
flaw is found cannot raise one.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import report
from .score import Outcome, summarise

_MUST_MATCH = (
    "manifest_revision", "semgrep_rules", "git_commit", "git_dirty", "scanner_code", "scorer_code",
)  # fmt: skip


class CombineError(ValueError):
    """The runs do not measure the same thing."""


def _made(run: dict) -> list[str]:
    """When the runs behind this result were made, earliest first."""
    return sorted(run.get("combined_from") or [run["timestamp"]])


def _in_time_order(runs: list[dict]) -> list[dict]:
    """The earlier figure wins, so the order must not be the caller's to choose."""
    ordered = sorted(runs, key=_made)
    for at, run in enumerate(ordered):
        ids = {entry["id"] for entry in run["entries"]}
        for later in ordered[at + 1 :]:
            overlaps = _made(later)[0] <= _made(run)[-1]
            if overlaps and ids & {entry["id"] for entry in later["entries"]}:
                raise CombineError("the runs overlap in time: combine the original runs instead")
    return ordered


def _header(runs: list[dict]) -> dict:
    for key in _MUST_MATCH:
        if any(key not in run for run in runs):
            raise CombineError(f"a run does not record its {key}")
        if len({run[key] for run in runs}) > 1:
            raise CombineError(f"the runs differ in {key}")
    tools: dict[str, str] = {}
    for run in runs:
        for name, version in run["tools"].items():
            if tools.setdefault(name, version) != version:
                raise CombineError(f"the runs used different versions of {name}")
    return {
        "timestamp": max(run["timestamp"] for run in runs),
        "combined_from": sorted(made for run in runs for made in _made(run)),
        **{key: runs[0][key] for key in _MUST_MATCH},
        "tools": dict(sorted(tools.items())),
        "entries_expected": max(run.get("manifest_entries", run["entries_expected"]) for run in runs),
    }


def _fill(kept: dict, later: dict) -> dict:
    """``kept`` with each commit it has no figure for taken from a later run of that commit."""
    scan_missing, fix_missing = kept["in_range"] is None, kept["fixed_in_range"] is None
    merged = dict(kept)
    if scan_missing:
        merged.update(in_range=later["in_range"], same_file=later["same_file"])
    if fix_missing:
        merged.update(fixed_in_range=later["fixed_in_range"], fixed_same_file=later["fixed_same_file"])
    if merged["in_range"] is not None and merged["fixed_in_range"] is not None:
        merged["failure"] = None
    elif scan_missing and merged["in_range"] is not None:
        merged["failure"] = later["failure"] or kept["failure"]
    return merged


def _entries(runs: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for run in runs:
        for entry in run["entries"]:
            kept = merged.setdefault(entry["id"], {**entry, "outcomes": dict(entry["outcomes"])})
            for scanner, outcome in entry["outcomes"].items():
                if kept["outcomes"][scanner]["failure"]:
                    kept["outcomes"][scanner] = _fill(kept["outcomes"][scanner], outcome)
    return list(merged.values())


def combine(folders: list[Path], out: Path) -> None:
    runs = [json.loads((folder / "results.json").read_text()) for folder in folders]
    header = _header(runs)
    entries = _entries(_in_time_order(runs))
    totals = summarise(
        (entry["language"], scanner, Outcome(**outcome))
        for entry in entries
        for scanner, outcome in entry["outcomes"].items()
    )
    report.write(out, header, entries, totals)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cve-corpus-combine", description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+", help="result directories, in any order")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    combine(args.runs, args.output)
    print((args.output / "results.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
