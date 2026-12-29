"""What the engine says it did not do.

Fails closed: every entry of ``errors`` is a gap unless it is known to be
harmless. Messages name rules and counts only, never the engine's own text,
which carries paths and file names from the repository.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from .report import EngineError, Report, rule_name

LABELS = {"java": "Java", "python": "Python", "javascript": "JavaScript/TypeScript"}
_USED = {"java": {"Java"}, "python": {"Python"}, "javascript": {"JavaScript", "TypeScript"}}
_PARSE = frozenset({"Syntax error", "Lexical error", "Other syntax error", "PartialParsing"})
_RAN_OUT = {"Timeout": "time limit", "Out of memory": "memory limit"}
# Matched on the engine's wording: the contract tests produce both with the real binary.
_LEFT_OUT = re.compile(r"(\d+) (\w+) targets? under .* absent from the interfile graph", re.DOTALL)
_DEPTH = re.compile(r"rule (\S+?): the interfile search stopped at depth")


@dataclass
class Coverage:
    gaps: list[str] = field(default_factory=list)
    unparsed_files: set[str] = field(default_factory=set)
    depth_capped_rules: list[str] = field(default_factory=list)
    files_not_analysed: int = 0


def _read(error: EngineError, seen: Coverage, ran_out: dict[str, set[str]], other: set[str]) -> None:
    if error.kind in _PARSE:
        seen.unparsed_files.add(error.path or "unknown")
    elif error.kind in _RAN_OUT:
        ran_out.setdefault(error.kind, set()).add(rule_name(error.rule_id or "a rule"))
    elif match := _LEFT_OUT.search(error.message):
        count, language = int(match[1]), match[2]
        noun = "file was" if count == 1 else "files were"
        seen.gaps.append(
            f"{count} {language} {noun} left out of the cross-file graph (for example by a "
            "tsconfig.json exclude) and not analysed for flows across files"
        )
    elif match := _DEPTH.search(error.message):
        seen.depth_capped_rules.append(rule_name(match[1]))
    else:
        other.add(error.kind)


def assess(report: Report, language: str, files: Sequence[str]) -> Coverage:
    seen = Coverage()
    ran_out: dict[str, set[str]] = {}
    other: set[str] = set()
    for error in report.errors:
        _read(error, seen, ran_out, other)
    for kind, rules in sorted(ran_out.items()):
        seen.gaps.append(f"{LABELS[language]} rules hit the {_RAN_OUT[kind]}: {', '.join(sorted(rules))}")
    if other:
        seen.gaps.append(f"The {LABELS[language]} analysis reported errors: {', '.join(sorted(other))}")
    seen.files_not_analysed = len(set(files) - set(report.paths.scanned))
    analysed = report.paths.scanned and not ran_out and not other
    if analysed and not _USED[language] & set(report.interfile_languages_used):
        seen.gaps.append(f"{LABELS[language]} was not followed across files by the engine")
    seen.depth_capped_rules = sorted(set(seen.depth_capped_rules))
    return seen
