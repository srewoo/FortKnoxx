"""The words of an issue, from the cut and masked message of the notification service."""

from __future__ import annotations

from services.notify.jira.client import Blocks
from services.notify.models import FindingLine, Notification

_SUMMARY_MAX = 255
_TEXT_MAX = 30_000  # Jira refuses a description over 32,767 characters
_OURS = "This issue's status does not change the finding or the release gate in FortKnoxx."


def summary(note: Notification) -> str:
    worst = note.findings[0]
    what = (
        f"{worst.severity}: {worst.title}" if worst.title else f"{worst.severity} {worst.rule or 'finding'}"
    )
    others = len(note.findings) - 1 + note.more_count
    tail = f" (+{others} more)" if others else ""
    where = f" in {note.repository}{tail}"
    return " ".join(f"{what[: _SUMMARY_MAX - len(where)]}{where}".split())[:_SUMMARY_MAX]


def finding_text(line: FindingLine) -> str:
    head = f"[{line.severity}] {line.title}".rstrip()
    parts = [head, line.location, line.rule, line.description]
    if line.remediation:
        parts.append(f"Remediation: {line.remediation}")
    return "\n".join(part for part in parts if part)


def description(note: Notification) -> Blocks:
    text = "\n\n".join(finding_text(line) for line in note.findings)[:_TEXT_MAX]
    blocks = [(False, f"Reported by FortKnoxx, scan {note.scan_id} ({note.scan_kind})."), (True, text)]
    blocks.append((True, f"Repository: {note.repository}"))
    if note.more_count:
        blocks.append((False, f"{note.more_count} more not listed here."))
    if note.link:  # ours, from FORTKNOXX_PUBLIC_URL
        blocks.append((False, f"Open in FortKnoxx: {note.link}"))
    return [*blocks, (False, _OURS)]
