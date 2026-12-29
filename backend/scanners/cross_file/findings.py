"""Engine results as finding dicts, one per sink line and weakness."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scanners.inline_suppression import mark, on_lines
from scanners.problems import scan_problem

from .report import Report, Result, rule_name
from .trace import flatten, inside, masked

DETECTOR = "Opengrep cross-file"


def _finding(result: Result, path: str, root: Path, version: str) -> dict[str, Any]:
    rule = rule_name(result.check_id)
    meta = result.extra.metadata
    flat = flatten(result.extra.dataflow_trace, root)
    if flat is None:
        scan_problem(f"Cross-file analysis: the path of a {rule} finding could not be read")
    steps, elided = flat or (None, 0)
    line = result.start.line
    finding = {
        "file_path": path,
        "line_start": line,
        "line_end": result.end.line,
        "title": str(meta.get("title") or rule),
        "description": result.extra.message,
        "severity": str(meta.get("finding_severity") or "high"),
        "cwe": meta.get("cwe"),
        "rule_id": rule,
        "category": rule,
        # Two sinks in the same few lines are two findings.
        "dedup_key": f"{rule}:{line}",
        "detected_by": DETECTOR,
        "code_snippet": masked(result.extra.lines),
        "taint_trace": steps,
        "trace_elided": elided,
        "cross_file": len({s["file_path"] for s in steps}) > 1 if steps else None,
        "dataflow": {"status": "confirmed", "engine": f"opengrep-interfile/{version}"},
    }
    if directive := on_lines(root / path, line - 1, result.end.line, "opengrep"):
        mark(finding, directive)
    return finding


def _length(finding: dict[str, Any]) -> int:
    return len(finding["taint_trace"] or ()) or 10**6


def to_findings(report: Report, root: Path, version: str) -> list[dict[str, Any]]:
    best: dict[tuple[str, int, str], dict[str, Any]] = {}
    for result in report.results:
        path = inside(root, result.path)
        if path is None:
            scan_problem("Cross-file analysis named a file outside the repository; that finding was dropped")
            continue
        finding = _finding(result, path, root, version)
        key = (path, finding["line_start"], str(finding["cwe"]))
        if key not in best or _length(finding) < _length(best[key]):
            best[key] = finding
    return sorted(best.values(), key=lambda f: (f["file_path"], f["line_start"], f["rule_id"]))
