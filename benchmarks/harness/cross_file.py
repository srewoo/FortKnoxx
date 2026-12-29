"""The cross-file engine (ADR-029) as a harness adapter.

Off unless asked for, as in the product. A prediction keeps the trace and the
engine's verdict, so the verifier treats it as production does. Any gap the
engine reports fails the run: a partly analysed tree is not scored.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from api.schemas.cross_file import CrossFileSummary
from engines.triage.cwe_map import normalise_cwe
from scanners import cross_file
from scanners.problems import start_collecting

from .engine_result import EngineResult, done, failed, not_run

NAME = "cross_file"
_KEPT = ("taint_trace", "trace_elided", "cross_file", "dataflow")


def analyse(target: Path) -> tuple[list[dict], list[str], CrossFileSummary]:
    """``(predictions with absolute paths, everything it could not check, summary)``."""
    root = target.resolve()
    problems = start_collecting()
    findings, summary = asyncio.run(cross_file.scan(str(root)))
    predictions = [
        {
            "file": str(root / f["file_path"]),
            "line": f["line_start"],
            "end_line": f["line_end"],
            "scanner": NAME,
            "cwe": normalise_cwe(f["cwe"]),
            "rule_id": f["rule_id"],
            **{key: f.get(key) for key in _KEPT},
        }
        for f in findings
    ]
    return predictions, problems, summary


def scan_cross_file(target: Path) -> EngineResult:
    if reason := cross_file.skip_reason(str(target)):
        return not_run(NAME, reason)
    try:
        predictions, problems, summary = analyse(target)
    except (OSError, RuntimeError) as exc:
        return failed(NAME, str(exc))
    if problems:
        return failed(NAME, "; ".join(problems[:3]))
    skipped = summary.files_not_analysed
    warnings = [f"cross-file analysis passed over {skipped} file(s), for example oversize ones"] if skipped else []
    return done(NAME, predictions, warnings)
