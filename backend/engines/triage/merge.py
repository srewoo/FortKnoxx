"""Merge findings of different scanners that point at the same defect on the same line."""

from __future__ import annotations

from typing import Any

from .advisories import is_dependency, scanners_of, worst_severity
from .cwe_map import canonical_cwe_family
from .evidence_level import evidence_level
from .hidden import record_merge
from .placeholder_secrets import is_secret_finding

# Turning certificate checks off is filed as either of these.
_SAME_DEFECT = {"transport.cleartext": "tls.validation"}


# Reasons to doubt a finding: they hold for the merged one only if both scanners' reports have them.
# An inline comment next to one report must not mute what another tool still says.
_DOUBTS = (
    "review_hint",
    "review_source",
    "in_test_code",
    "dev_only",
    "inline_suppressed",
    "inline_suppression",
)
# Proof: one scanner having it is enough.
_PROOFS = ("verified", "kev", "runtime_verified", "reachable", "known_format", "private_key")


def combine_evidence(kept: dict[str, Any], other: dict[str, Any]) -> None:
    """Carry what is known about ``other`` over to ``kept``: the stronger evidence wins."""
    for name in _DOUBTS:
        if not other.get(name):
            kept.pop(name, None)
    for name in _PROOFS:
        if other.get(name):
            kept[name] = other[name]
    if (other.get("dataflow") or {}).get("status") == "confirmed":
        kept["dataflow"] = other["dataflow"]
    if other.get("taint_trace") and not kept.get("taint_trace"):
        kept.update({name: other.get(name) for name in ("taint_trace", "trace_elided", "cross_file")})
    for name in ("cwe", "rule_id", "code_snippet"):
        if not kept.get(name) and other.get(name):
            kept[name] = other[name]
    # Computed once when findings are read in, so a merge has to say it again.
    kept["evidence_level"] = evidence_level(kept)


def _key(finding: dict[str, Any]) -> tuple[str, int, str] | None:
    family = canonical_cwe_family(str(finding.get("cwe") or "") or None)
    if is_secret_finding(finding):
        family = "secret"  # Gitleaks gives no CWE, Horusec another one than the rest
    line = finding.get("line_start") or 0
    if is_dependency(finding) or finding.get("url") or family == "unclassified" or line < 1:
        return None
    return str(finding.get("file_path")), line, _SAME_DEFECT.get(family, family)


def merge_same_line(
    findings: list[dict[str, Any]], dropped: list[dict] | None = None
) -> list[dict[str, Any]]:
    """One finding per (file, line, weakness) when *different* scanners agree.

    Two rules of one scanner stay separate: the scanner itself says they differ.
    """
    merged: list[dict[str, Any]] = []
    by_key: dict[tuple, list[dict[str, Any]]] = {}
    for finding in findings:
        key = _key(finding)
        names = set(scanners_of([finding]))
        match = next(
            (m for m in by_key.get(key, []) if not names & set(scanners_of([m]))), None
        ) if key else None  # fmt: skip
        if match is None:
            merged.append(finding)
            by_key.setdefault(key, []).append(finding)
            continue
        combine_evidence(match, finding)
        record_merge(match, finding, dropped)
        match["severity"] = worst_severity([match, finding])
        match["detected_by_scanners"] = scanners_of([match, finding])
        match["detection_count"] = len(match["detected_by_scanners"])
        confidence = max(float(f.get("confidence_score") or 0.5) for f in (match, finding))
        match["confidence_score"] = round(min(1.0, confidence + 0.1), 3)
        match["also_reported_as"] = [*match.get("also_reported_as", []), str(finding.get("title"))[:200]]
    return merged
