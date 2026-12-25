"""Put the result of a pull request scan where the reviewer is: status, summary, line comments."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from services.git_tokens import clone_token
from services.scan_state import ScanState, normalize_status
from services.scan_verdict import findings_of, verdict

from .hosts import Host, HostError, host_for
from .manual import is_manual, refusal
from .report import MARKER, by_severity, fingerprint_marker, headline, inline, scan_url, summary

logger = logging.getLogger(__name__)

_MAX_LINE_COMMENTS = 10


def _wanted(scan: dict[str, Any], token: str | None) -> bool:
    pull = scan.get("pull_request") or {}
    return bool(token and pull.get("number") and pull.get("head_sha"))


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=20.0, follow_redirects=False)


async def _note_failure(db: Any, scan_id: str, error: Exception) -> None:
    """A result nobody was told about must be visible on the scan itself. It never changes the result."""
    logger.warning("Could not report scan %s on its pull request", scan_id, exc_info=error)
    text = str(error) if isinstance(error, HostError) else "The Git server sent an unexpected answer"
    await db.scans.update_one({"id": scan_id}, {"$set": {"pull_request.report_error": text}})


async def publish_pending(db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None) -> None:
    # A scan asked for through the API only ever reports a result: "pending" or
    # "stopped" from it would replace what the webhook's scan said.
    if not _wanted(scan, token) or is_manual(scan):
        return
    try:
        async with _client() as client:
            host = host_for(client, repo, scan["pull_request"], token)
            await host.set_status("pending", "Scanning the changes", scan_url(scan))
    except Exception as exc:  # noqa: BLE001 - see _note_failure
        await _note_failure(db, scan["id"], exc)


async def _line_comments(host: Host, findings: list[dict[str, Any]]) -> None:
    """One comment per blocking finding, never repeated for a later commit."""
    if not findings:
        return
    existing = "\n".join(await host.line_comments())
    for finding in findings[:_MAX_LINE_COMMENTS]:
        line = finding.get("line_start") or 0
        if line < 1 or fingerprint_marker(finding) in existing:
            continue
        try:
            await host.comment_on_line(inline(finding), str(finding["file_path"]), line)
        except HostError as exc:  # hosts only accept lines of the diff; the summary has it anyway
            logger.info("No line comment for %s: %s", finding.get("id"), exc)


async def _save_summary(host: Host, text: str, previous: list[dict[str, Any]]) -> None:
    for comment in reversed(previous[-_MAX_LINE_COMMENTS:]):
        try:
            await host.save_comment(text, comment["id"])
            return
        except HostError:  # someone else's comment that merely looks like ours
            logger.info("Could not edit comment %s; trying the next", comment["id"])
    await host.save_comment(text, None)


def _state(gate: dict[str, Any]) -> str:
    if gate["passed"]:
        return "success"
    return "failure" if gate["breach_count"] else "error"


async def _publish(host: Host, scan: dict[str, Any], gate: dict[str, Any], findings: list[dict]) -> None:
    # The status first: it is what blocks the merge.
    await host.set_status(_state(gate), headline(scan, gate), scan_url(scan))
    previous = [c for c in await host.comments() if str(c.get("body")).startswith(MARKER)]
    if findings or previous or not gate["passed"]:  # no comment to say that nothing was found
        await _save_summary(host, summary(scan, gate, findings), previous)
    blocking = {b["id"] for b in gate["breaches"]}
    await _line_comments(host, by_severity(f for f in findings if f.get("id") in blocking))


async def _publish_allowed(
    db: Any, host: Host, scan: dict[str, Any], gate: dict[str, Any], findings: list[dict]
) -> None:
    if is_manual(scan) and (why := await refusal(db, host, scan, gate)):
        note = {"pull_request.report_error": f"Not reported on the pull request: {why}"}
        await db.scans.update_one({"id": scan["id"]}, {"$set": note})
        return
    await _publish(host, scan, gate, findings)


async def publish_result(db: Any, scan_id: str, repo: dict[str, Any], token: str | None) -> None:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan or not _wanted(scan, token) or normalize_status(scan["status"]) is ScanState.CANCELLED:
        return
    gate = await verdict(db, scan)
    findings = await findings_of(db, scan, {})
    try:
        async with _client() as client:
            host = host_for(client, repo, scan["pull_request"], token)
            await _publish_allowed(db, host, scan, gate, findings)
    except Exception as exc:  # noqa: BLE001 - see _note_failure
        await _note_failure(db, scan_id, exc)


async def publish_ended(db: Any, git: Any, scan: dict[str, Any]) -> None:
    """For a scan that ends without a result: its check must not stay "pending" for ever."""
    repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0})
    try:
        token = await clone_token(git, repo) if repo else None
        if not _wanted(scan, token) or is_manual(scan):
            return
        now = await db.scans.find_one({"id": scan["id"]}, {"_id": 0}) or scan
        async with _client() as client:
            host = host_for(client, repo, scan["pull_request"], token)
            await host.set_status(
                "error", str(now.get("error_message") or "The scan was stopped"), scan_url(scan)
            )
    except Exception as exc:  # noqa: BLE001 - see _note_failure
        await _note_failure(db, scan["id"], exc)
