"""What chat and mail say, in our own words. Only ``Notification`` fields go in,
and no line ever reads as "nothing wrong": zero counts are left out."""

from __future__ import annotations

from services.notify.models import EventName, FindingLine, Notification

_HEADLINES = {
    EventName.GATE_FAILED: "Release gate failed",
    EventName.FINDING_NEW_HIGH: "New critical or high findings",
    EventName.SCAN_INCOMPLETE: "Scan did not complete",
    EventName.RISK_EXPIRING: "Accepted risk expires within 7 days",
    EventName.DISMISSAL_REVIEW: "A dismissal is waiting for review",
    EventName.DISMISSAL_DECIDED: "A dismissal request was decided",
    EventName.APPROVAL_REQUESTED: "A live scan is waiting for approval",
    EventName.APPROVAL_GRANTED: "A live test was approved",
    EventName.APPROVAL_REVOKED: "The approval of a live test was withdrawn",
}
_STATUS_LINES = {
    EventName.DISMISSAL_DECIDED: "Decision",
    EventName.APPROVAL_GRANTED: "Environment",
    EventName.APPROVAL_REVOKED: "Environment",
}
_REASONS = {
    "scan_incomplete": "the scan is incomplete",
    "severity_breach": "findings at a blocking severity",
    "known_exploited": "a known exploited vulnerability",
    "access_widened": "access is wider than the approved baseline",
}


def inert_links(text: str) -> str:
    """Chat and mail clients turn addresses into links; finding text must not become one."""
    return text.replace("://", ": //")


def headline(note: Notification) -> str:
    return ". ".join(_HEADLINES[event] for event in note.events)


def title(note: Notification) -> str:
    if note.test:
        return "Test message. It reports no scan"
    return f"{headline(note)} in {note.repository}"


def _gate(note: Notification) -> list[str]:
    if note.gate is None or note.gate.passed:
        return []
    reasons = ", ".join(_REASONS[c] for c in note.gate.reason_codes if c in _REASONS)
    count = f"{note.gate.breach_count} finding(s) breach the policy"
    return [f"Release gate failed: {count}{f' ({reasons})' if reasons else ''}."]


def summary(note: Notification) -> list[str]:
    counts = note.counts
    lines = _gate(note)
    lines += [f"{_STATUS_LINES[e]}: {note.status}" for e in note.events if e in _STATUS_LINES and note.status]
    found = [f"{label}: {n}" for label, n in (("Critical", counts.critical), ("High", counts.high)) if n]
    if found:
        lines.append(", ".join(found))
    if counts.held_for_review:
        lines.append(f"Not listed, held for review: {counts.held_for_review}")
    if EventName.SCAN_INCOMPLETE in note.events:
        lines.append(f"The scan ended as {note.status or 'incomplete'}: these results are not complete.")
    if counts.not_run_scanners:
        lines.append(f"These did not run or did not finish: {', '.join(counts.not_run_scanners)}")
    if counts.inconclusive_checks:
        lines.append(f"Checks that could not decide: {counts.inconclusive_checks}")
    if counts.over_ticket_cap:
        lines.append(
            f"No ticket was opened for {counts.over_ticket_cap} finding(s): over the per-scan limit."
        )
    return lines


def finding(line: FindingLine) -> str:
    return "\n".join(part for part in (f"[{line.severity}] {line.title}", line.location, line.rule) if part)


def more(note: Notification, *, dropped: int = 0) -> str:
    left = note.more_count + dropped
    return f"{left} more not listed here." if left else ""


def web_link(note: Notification) -> str | None:
    return note.link if note.link and note.link.startswith(("https://", "http://")) else None
