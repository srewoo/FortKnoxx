"""The text a reviewer reads. Finding titles come from scanned code and are untrusted."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from typing import Any

from services.scan_state import coverage_gaps, ignore_file_notes

from .select import NEW

MARKER = "<!-- fortknoxx-scan -->"
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_MAX_ROWS = 25


def plain(value: Any, limit: int = 160) -> str:
    """One line of inert text: no markup, links, mentions or table breaks."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    text = text if len(text) <= limit else text[: limit - 1] + "…"
    text = re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", text.replace("&", "&amp;").replace("<", "&lt;"))
    return text.replace("@", "@\u200b").replace("://", ":\u200b//")


def by_severity(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (_ORDER.get(str(f.get("severity")), 9), str(f.get("file_path"))))


def fingerprint_marker(finding: dict[str, Any]) -> str:
    return f"<!-- fortknoxx-finding:{finding.get('fingerprint')} -->"


def _place(finding: dict[str, Any]) -> str:
    line = finding.get("line_start")
    return plain(finding.get("file_path")) + (f":{line}" if line else "")


def _table(findings: list[dict[str, Any]]) -> list[str]:
    rows = ["| Severity | Finding | Where |", "| --- | --- | --- |"]
    rows += [
        f"| {plain(f.get('severity'))} | {plain(f.get('title'))} | {_place(f)} |"
        for f in findings[:_MAX_ROWS]
    ]
    if len(findings) > _MAX_ROWS:
        rows.append(f"\n{len(findings) - _MAX_ROWS} more are in FortKnoxx.")
    return rows


def headline(scan: dict[str, Any], gate: dict[str, Any]) -> str:
    """Short enough for a commit status."""
    if gate["scan_completeness"] != "COMPLETE" and not gate["breach_count"]:
        named = {
            f"{r.get('scanner')} ({str(r['detail']).lower()})" if r.get("detail") else str(r.get("scanner"))
            for r in coverage_gaps(scan)
        }
        broken = ", ".join(sorted(named))
        reason = f"Not everything could be checked: {broken}" if broken else scan.get("error_message")
        return str(reason or "The scan did not finish")[:140]
    if gate["passed"]:
        return "No new security problems that block merging"
    count = gate["breach_count"]
    return f"{count} new security problem{'s' if count != 1 else ''} to fix before merging"


def _details(title: str, findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return []
    return [
        "",
        f"<details><summary>{title} ({len(findings)})</summary>",
        "",
        *_table(findings),
        "",
        "</details>",
    ]


def summary(scan: dict[str, Any], gate: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """The one comment FortKnoxx keeps up to date on a pull request."""
    blocking = {b["id"] for b in gate["breaches"]}
    ordered = by_severity(findings)
    confirmed = [f for f in ordered if f.get("triage_tier") != "needs_review"]
    new = [f for f in confirmed if f.get("pull_request_role") == NEW]
    must_fix = [f for f in ordered if f.get("id") in blocking]
    lines = [MARKER, f"**FortKnoxx:** {plain(headline(scan, gate))}"]
    if must_fix:
        lines += ["", *_table(must_fix)]
    lines += _details("Other new findings", [f for f in new if f.get("id") not in blocking])
    lines += _details(
        "Older code in the changed files", [f for f in confirmed if f.get("pull_request_role") != NEW]
    )
    ignored = (scan.get("pull_request") or {}).get("ignored_config") or []
    if ignored:
        names = ", ".join(plain(name) for name in ignored)
        lines += ["", f"This pull request changes scanner settings ({names}). The old settings were used."]
    muted = (scan.get("pull_request") or {}).get("ignored_mutes") or []
    if muted:
        names = ", ".join(plain(name) for name in muted[:5]) + (" and others" if len(muted) > 5 else "")
        lines += [
            "",
            f"Comments that mute a scanner have no effect in the pull request that adds them ({names}).",
        ]
    if problems := [r for r in scan.get("status_reasons") or [] if r.get("kind") == "config"]:
        said = "; ".join(plain(f"{r['scanner']}: {r['reason']}") for r in problems[:5])
        lines += ["", f"Some suppression settings were not used. {said}"]
    for note in ignore_file_notes(scan)[:5]:  # the repository narrowing its own scan
        lines += ["", plain(note, 300)]
    commit = str(scan.get("commit_sha") or "")[:12]
    lines += ["", f"Commit {commit}. Only code this pull request changes is reported."]
    return "\n".join(lines)


def inline(finding: dict[str, Any]) -> str:
    severity = str(finding.get("severity") or "").capitalize()
    lines = [fingerprint_marker(finding), f"**{plain(severity)}: {plain(finding.get('title'))}**"]
    if finding.get("cwe"):
        lines.append(plain(finding["cwe"]))
    if finding.get("description"):
        lines += ["", plain(finding["description"], 600)]
    return "\n".join(lines)


def scan_url(scan: dict[str, Any]) -> str | None:
    base = os.environ.get("FORTKNOXX_PUBLIC_URL", "").rstrip("/")
    return f"{base}/scan/{scan['id']}" if base.startswith(("https://", "http://")) else None
