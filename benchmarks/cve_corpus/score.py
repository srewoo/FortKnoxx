"""Scoring rules, free of any I/O.

An engine that failed never counts as a miss: the figures that depend on it
are ``None`` and left out of the denominator.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from engines.triage.cwe_map import canonical_cwe_family  # noqa: E402

Range = tuple[int, int]
Hunk = tuple[int, int, int, int]

# Families the product keeps apart for de-duplication but that name one flaw here.
_SAME_FLAW = (
    frozenset({"injection.code", "injection.template"}),
    frozenset({"auth.broken", "authz.idor", "cwe.cwe-863"}),
    frozenset({"path_traversal", "cwe.cwe-73"}),
)


@dataclass(frozen=True)
class Run:
    """What one scanner reported on one commit, with repository-relative files."""

    findings: list[dict]
    failure: str | None = None


@dataclass(frozen=True)
class Outcome:
    in_range: bool | None = None
    same_file: bool | None = None
    fixed_in_range: bool | None = None
    fixed_same_file: bool | None = None
    failure: str | None = None


@dataclass(frozen=True)
class Totals:
    entries: int
    scored: int
    failed: int
    in_range: int
    same_file: int
    #: Detected entries whose fixed commit could be scanned too.
    fixed_scored_of_detected: int
    still_reported: int

    @property
    def recall(self) -> float | None:
        return self.in_range / self.scored if self.scored else None


def families(cwes: Iterable[str]) -> set[str]:
    found = {canonical_cwe_family(c) for c in cwes} - {"unclassified"}
    for group in _SAME_FLAW:
        if found & group:
            found |= group
    return found


def _map_line(line: int, hunks: Sequence[Hunk], *, last: bool) -> int:
    """The line's number after the fix; a rewritten line maps to the edge of its replacement."""
    offset = 0
    for old_start, old_count, new_start, new_count in hunks:
        # A pure insertion (count 0) sits after ``old_start``.
        first_old = old_start if old_count else old_start + 1
        if line < first_old:
            break
        if line < first_old + old_count:
            first_new = new_start if new_count else new_start + 1
            return first_new + new_count - 1 if last else first_new
        offset += new_count - old_count
    return line + offset


def translate(span: Range, hunks: Sequence[Hunk]) -> Range | None:
    """Where the flawed lines are after the fix, or None if they were deleted."""
    start = _map_line(span[0], hunks, last=False)
    end = _map_line(span[1], hunks, last=True)
    return (start, end) if end >= start else None


def _overlaps(finding: dict, spans: Sequence[Range]) -> bool:
    start = finding.get("line")
    if not start:
        return False
    end = finding.get("end_line") or start
    return any(start <= last and end >= first for first, last in spans)


def _matches(run: Run, file: str, wanted: set[str], spans: Sequence[Range]) -> tuple[bool, bool]:
    here = [f for f in run.findings if f.get("file") == file and families([f.get("cwe")]) & wanted]
    return any(_overlaps(f, spans) for f in here), bool(here)


def score_entry(
    *,
    file: str,
    lines: Sequence[Range],
    cwes: Sequence[str],
    vulnerable: Run,
    fixed: Run,
    hunks: Sequence[Hunk],
) -> Outcome:
    wanted = families(cwes)
    in_range = same_file = fixed_in_range = fixed_same_file = None
    if vulnerable.failure is None:
        in_range, same_file = _matches(vulnerable, file, wanted, lines)
    if fixed.failure is None:
        after = [span for old in lines if (span := translate(old, hunks))]
        fixed_in_range, fixed_same_file = _matches(fixed, file, wanted, after)
    return Outcome(in_range, same_file, fixed_in_range, fixed_same_file, vulnerable.failure or fixed.failure)


def _totals(outcomes: list[Outcome]) -> Totals:
    scored = [o for o in outcomes if o.in_range is not None]
    checked = [o for o in scored if o.in_range and o.fixed_in_range is not None]
    return Totals(
        entries=len(outcomes),
        scored=len(scored),
        failed=sum(o.failure is not None for o in outcomes),
        in_range=sum(bool(o.in_range) for o in scored),
        same_file=sum(bool(o.same_file) for o in scored),
        fixed_scored_of_detected=len(checked),
        still_reported=sum(bool(o.fixed_in_range) for o in checked),
    )


def summarise(rows: Iterable[tuple[str, str, Outcome]]) -> dict[tuple[str, str], Totals]:
    """Totals per ``(language, scanner)``, plus ``("all", scanner)``."""
    grouped: dict[tuple[str, str], list[Outcome]] = {}
    for language, scanner, outcome in rows:
        for key in ((language, scanner), ("all", scanner)):
            grouped.setdefault(key, []).append(outcome)
    return {key: _totals(outcomes) for key, outcomes in sorted(grouped.items())}
