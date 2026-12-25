"""One finished scan -> the events to tell, and the findings to remember."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from engines.triage.advisories import scanners_of
from engines.triage.evidence_gate import NEEDS_REVIEW
from services.finding_triage import is_gate_exempt
from services.notify.content import count_findings, gate_summary, severity_of
from services.notify.identity import keys_of, place_of
from services.notify.models import Event, EventName, ScanKind
from services.notify.scan_facts import is_incomplete, kind_of, not_run, on_default_branch
from services.scan_state import ScanState, normalize_status
from services.scan_verdict import findings_of, verdict

# Kinds whose findings live in ``vulnerabilities`` in full (runner results can be filtered or kept away).
_REMEMBERED = frozenset({"repository", "live", "agent"})


@dataclass
class Digest:
    events: list[Event] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)  # all tiers
    rows: list[dict[str, Any]] = field(default_factory=list)  # for the ledger
    kind: ScanKind = "repository"
    default_branch: bool = False


def _rows(findings: Sequence[Mapping[str, Any]], kind: str) -> list[dict[str, Any]]:
    """Not what is held for review: confirmed later, it is still news."""
    rows = []
    for finding in findings:
        if finding.get("triage_tier") == NEEDS_REVIEW:
            continue
        keys = list(keys_of(finding, kind))
        about = {"aliases": keys, "severity": severity_of(finding), "scan_kind": kind,
                 "scanners": scanners_of([dict(finding)]), "place": place_of(finding)}  # fmt: skip
        rows += [{"key": key, **about} for key in keys]
    return rows


async def _new_high(db: Any, scan: dict[str, Any], findings: list[dict], kind: str) -> tuple[list, int]:
    """Critical and high ones no earlier scan of this repository reported, and how many are held."""
    high = [f for f in findings if severity_of(f) in ("critical", "high") and not is_gate_exempt(f)]
    keyed = [(f, keys_of(f, kind)) for f in high]
    wanted = sorted({key for _, keys in keyed for key in keys})
    # A row written for this very scan (a replay after a crash) does not make it old.
    query = {"repo_id": scan["repo_id"], "key": {"$in": wanted}, "first_scan_id": {"$ne": scan["id"]}}
    known = {row["key"] for row in await db.notify_seen.find(query, {"_id": 0, "key": 1}).to_list(None)}
    new = [f for f, keys in keyed if not known.intersection(keys)]
    listed = [f for f in new if f.get("triage_tier") != NEEDS_REVIEW]
    return listed, len(new) - len(listed)


async def _runner_branch(db: Any, scan: Mapping[str, Any]) -> str | None:
    job = await db.scan_jobs.find_one({"scan_id": scan["id"]}, {"_id": 0, "target": 1})
    return ((job or {}).get("target") or {}).get("branch")


async def _gate(db: Any, scan: dict[str, Any], out: Digest) -> dict[str, Any] | None:
    if not (out.default_branch or out.kind == "pull_request"):
        return None
    found = await verdict(db, scan)
    return None if found["passed"] else {"name": EventName.GATE_FAILED, "gate": gate_summary(found)}


async def digest(db: Any, scan: dict[str, Any], repo: Mapping[str, Any]) -> Digest:
    """Nothing for a cancelled scan: somebody stopped it, and it shows nothing either way."""
    kind = kind_of(scan)
    branch = await _runner_branch(db, scan) if kind == "runner" else None
    # A live test of the running application is not tied to a branch.
    default = kind in ("live", "agent") or on_default_branch(scan, repo, branch)
    out = Digest(kind=kind, default_branch=default)
    if normalize_status(scan.get("status")) is ScanState.CANCELLED:
        return out
    out.findings = await findings_of(db, scan, {})
    wanted: list[dict[str, Any]] = [{"name": EventName.SCAN_INCOMPLETE}] if is_incomplete(scan) else []
    if gate := await _gate(db, scan, out):
        wanted.append(gate)
    held = count_findings(out.findings).held_for_review
    if default and kind in _REMEMBERED:
        new, held = await _new_high(db, scan, out.findings, kind)
        out.rows = _rows(out.findings, kind)
        if new:
            wanted.append({"name": EventName.FINDING_NEW_HIGH, "findings": new})
    else:
        new = []
    counts = count_findings(new).model_copy(
        update={"held_for_review": held, "not_run_scanners": not_run(scan)}
    )
    common = {"source": f"scan:{scan['id']}", "repo_id": scan["repo_id"], "scan_id": scan["id"], "scan_kind": kind,
              "status": str(scan.get("status") or ""), "counts": counts, "occurred_at": scan.get("completed_at")}  # fmt: skip
    out.events = [Event(**common, **extra) for extra in wanted]
    return out
