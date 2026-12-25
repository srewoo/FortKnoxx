"""The errors and warnings ZAP's Automation Framework prints when a plan ends.

The exit code says whether there were any (1 errors, 2 warnings); this only
recovers their text. Output it does not recognise yields nothing, and the
run is still marked by its exit code.
"""

from __future__ import annotations

_HEADINGS = {"Automation plan failures:": "errors", "Automation plan warnings:": "warnings"}
_MAX_LINES = 20
_MAX_CHARS = 300


def plan_messages(output: str) -> tuple[list[str], list[str]]:
    """``(errors, warnings)``: the indented lines under each summary heading."""
    found: dict[str, list[str]] = {"errors": [], "warnings": []}
    current = ""
    for line in output.splitlines():
        heading = next((kind for text, kind in _HEADINGS.items() if line.rstrip().endswith(text)), "")
        if heading:
            current = heading
        elif current and line[:1].isspace() and line.strip():
            found[current].append(line.strip()[:_MAX_CHARS])
        else:
            current = ""
    return found["errors"][:_MAX_LINES], found["warnings"][:_MAX_LINES]
