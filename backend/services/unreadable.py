"""The record of a scanner result that could not be read into a finding.

It could have been a real flaw, so it is listed with the hidden findings.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from pydantic import ValidationError

from services.finding_paths import relative_path

logger = logging.getLogger(__name__)

_PATHS = ("path", "File", "file_path", "Target", "endpoint_file")


def _value(raw: Any, name: str) -> Any:
    return raw.get(name) if isinstance(raw, dict) else getattr(raw, name, None)


def _line(raw: Any) -> int | None:
    start = _value(raw, "start")
    found = (
        start.get("line") if isinstance(start, dict) else None,
        *(_value(raw, name) for name in ("StartLine", "line_start", "line_number", "endpoint_line")),
    )
    return next((n for n in found if isinstance(n, int)), None)


def _why(error: Exception) -> str:
    """Never the error's text: it quotes the values, and one of them may be a secret."""
    if isinstance(error, ValidationError):
        fields = sorted({".".join(str(part) for part in e["loc"]) for e in error.errors()})
        return f"unexpected value in: {', '.join(fields)}"
    return "unexpected format"


def unreadable_result(scanner: str, raw: Any, error: Exception) -> dict[str, Any]:
    reason = f"{scanner} reported a result that could not be read ({_why(error)})"
    logger.warning("%s", reason)
    return {
        "id": str(uuid.uuid4()),
        "detected_by": scanner,
        "title": f"Unreadable {scanner} result",
        "file_path": next((v for name in _PATHS if isinstance(v := _value(raw, name), str)), None),
        "line_start": _line(raw),
        "suppressed_stage": "unreadable",
        "suppressed_reason": reason,
    }


def inside_checkout(rows: list[dict[str, Any]], repo_path: str) -> list[dict[str, Any]]:
    """Name files as findings do; a path that isn't in the checkout tells a reader only about the server."""
    for row in rows:
        if path := row["file_path"]:
            path = relative_path(path, repo_path)
            row["file_path"] = None if path.startswith(("/", "..", "file:")) else path
    return rows
