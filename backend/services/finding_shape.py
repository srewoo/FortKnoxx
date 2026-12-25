"""One shape for every stored finding, whichever scanner produced it."""

from __future__ import annotations

from typing import Any

from engines.triage.evidence_level import evidence_level
from services.normalisation import map_to_owasp


def complete_finding(raw: dict[str, Any], scanner_name: str = "Unknown") -> dict[str, Any]:
    """Return ``raw`` with the fields every reader relies on filled in.

    Some scanners (OSV, kube-bench, prowler, ...) have no line numbers, or call
    themselves ``scanner`` instead of ``detected_by``. One such finding used to
    make the API reject the whole list, so the scan looked empty.
    """
    title = str(raw.get("title") or "Security issue")
    description = str(raw.get("description") or "")
    # Their rule id is the closest thing to a category; it is replaced by our own id on storage.
    category = str(raw.get("category") or raw.get("rule_id") or raw.get("id") or "uncategorized")
    line = raw.get("line_start") or 0
    return {
        **raw,
        "evidence_level": evidence_level(raw),
        "title": title,
        "description": description,
        "category": category,
        "owasp_category": raw.get("owasp_category") or map_to_owasp(category, title, description),
        "file_path": raw.get("file_path") or "unknown",
        "line_start": line,
        "line_end": raw.get("line_end") or line,
        "severity": raw.get("severity") or "medium",
        "detected_by": raw.get("detected_by") or raw.get("scanner") or scanner_name,
    }


# Written by the storage layer; never part of what a caller is shown.
_STORAGE_ONLY = ("_id", "tenant_id")


def public_row(row: dict[str, Any]) -> dict[str, Any]:
    """``row`` without the fields only the database needs."""
    return {key: value for key, value in row.items() if key not in _STORAGE_ONLY}
