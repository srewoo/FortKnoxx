"""Severity floors for LLM-assigned findings (PRD Part II task 1.5).

A CWE → minimum-severity table (``rules/severity_floors.yml``) applied after
LLM triage. It only ever raises a severity. The change is recorded on the
finding as ``severity_floor`` so reports can show why a rating moved.
Rollback: ``FORTKNOXX_SEVERITY_FLOORS=0``.
"""

from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

FLOORS_FILE = Path(__file__).resolve().parents[2] / "rules" / "severity_floors.yml"
ORDER = ("info", "low", "medium", "high", "critical")
_CWE_NUM = re.compile(r"(?:CWE[-_ ]?)?(\d{1,5})\b", re.IGNORECASE)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_SEVERITY_FLOORS", "1") != "0"


@lru_cache(maxsize=1)
def load_floors(path: str = str(FLOORS_FILE)) -> dict[str, str]:
    """``{"CWE-89": "high", ...}``; the highest level wins if a CWE is listed twice."""
    doc = yaml.safe_load(Path(path).read_text()) or {}
    floors: dict[str, str] = {}
    for level in ORDER:
        for cwe in doc.get(level) or []:
            floors[_canonical(str(cwe)) or str(cwe)] = level
    return floors


def _canonical(raw: str) -> str | None:
    match = _CWE_NUM.search(raw)
    return f"CWE-{int(match.group(1))}" if match else None


def _cwes(finding: dict[str, Any]) -> list[str]:
    raw = finding.get("cwe") or finding.get("cwe_id") or []
    values = raw if isinstance(raw, list) else [raw]
    return [c for v in values if v and (c := _canonical(str(v)))]


def is_llm_assigned(finding: dict[str, Any]) -> bool:
    return finding.get("severity_source") == "llm" or str(finding.get("detected_by") or "").endswith("(AI)")


def floor_for(finding: dict[str, Any]) -> tuple[str, str] | None:
    """``(cwe, minimum severity)`` of the strictest floor that applies, if any."""
    floors = load_floors()
    hits = [(ORDER.index(floors[c]), c) for c in _cwes(finding) if c in floors]
    if not hits:
        return None
    rank, cwe = max(hits)
    return cwe, ORDER[rank]


def apply_severity_floors(findings: list[dict[str, Any]]) -> int:
    """Raise LLM-assigned severities to their CWE floor in place; return how many changed."""
    if not enabled():
        return 0
    raised = 0
    for finding in findings:
        if not is_llm_assigned(finding):
            continue
        floor = floor_for(finding)
        current = str(finding.get("severity") or "info").lower()
        current = current if current in ORDER else "info"
        if floor and ORDER.index(floor[1]) > ORDER.index(current):
            finding["severity_floor"] = {"from": current, "to": floor[1], "cwe": floor[0]}
            finding["severity"] = floor[1]
            raised += 1
    return raised
