"""The source lines shown for a Semgrep finding."""

from __future__ import annotations

_SNIPPET_MAX_LINES = 12


def semgrep_snippet(finding: dict) -> str:
    """Source lines for a Semgrep finding.

    Semgrep's registry returns the literal ``"requires login"`` instead of
    ``extra.lines`` for logged-out users, which used to be stored as the
    snippet of every registry finding. Read the lines from the file instead.
    """
    lines = (finding.get("extra") or {}).get("lines") or ""
    if lines and lines.strip() != "requires login":
        return lines
    path = finding.get("path") or ""
    start = (finding.get("start") or {}).get("line") or 0
    end = (finding.get("end") or {}).get("line") or start
    if not path or start <= 0:
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            src = fh.readlines()
    except OSError:
        return ""
    end = min(end, start + _SNIPPET_MAX_LINES - 1, len(src))
    return "".join(src[start - 1 : end]).rstrip("\n")
