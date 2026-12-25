"""Is a finding reported before still there? Present, absent or unknown.

"Absent" is only said when this scan could have reported it: a complete
repository scan of the default branch, in which every scanner that reported it
ran again. Everything else is unknown, and unknown changes nothing.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from services.notify.identity import keys_of, place_of
from services.notify.scan_facts import kind_of
from services.scan_state import ScanState, normalize_status

Presence = Literal["present", "absent", "unknown"]
FINDINGS_CAP = 20_000  # what services.scan_verdict.findings_of reads

# A finding's ``detected_by``, lower-cased -> the name of the scanner's run in ``scanner_runs``.
# A name that is not here (AI scanners among them) makes presence unknown.
SCANNER_RUNS: dict[str, str] = {
    **{name: name for name in (
        "semgrep", "gitleaks", "trivy", "checkov", "bandit", "trufflehog", "grype", "eslint", "brakeman",
        "njsscan", "codeql", "nuclei", "gosec", "spotbugs", "pyre", "zap", "api_fuzzer", "horusec", "snyk",
        "schemathesis", "garak", "promptfoo", "kics", "kubescape", "ci_workflow_scanner",
        "dependency_confusion_scanner",
    )},
    "fortknoxx dataflow": "fortknoxx_dataflow",
    "snyk-code": "snyk",
    "zizmor": "ci_workflow_scanner",
    "osv-scanner": "osv_scanner",
    "pip-audit": "pip_audit",
    "npm-audit": "npm_audit",
    "yarn-audit": "npm_audit",
    "kube-bench": "kube_bench",
    "kube-hunter": "kube_hunter",
    "prowler-aws": "prowler",
    "prowler-azure": "prowler",
    "prowler-gcp": "prowler",
    "skillspector": "agent_skill_scanner",
}  # fmt: skip


@dataclass(frozen=True)
class Observed:
    """What one scan reported."""

    keys: frozenset[str]
    suppressed: frozenset[str]
    # Files holding a suppressed finding that can't be matched reliably.
    unsure_places: frozenset[str]
    truncated: bool


def observe(scan: Mapping[str, Any], findings: Sequence[Mapping[str, Any]], scan_kind: str) -> Observed:
    """``findings``: all of the scan's findings, whatever their triage tier."""
    hidden = scan.get("suppressed_findings") or []
    return Observed(
        keys=frozenset(key for f in findings for key in keys_of(f, scan_kind)),
        suppressed=frozenset(key for f in hidden for key in keys_of(f, scan_kind)),
        unsure_places=frozenset(place_of(f) for f in hidden if not f.get("fingerprint")),
        truncated=(scan.get("suppressed_count") or 0) != len(hidden) or len(findings) >= FINDINGS_CAP,
    )


def _ran_again(scan: Mapping[str, Any], scanners: Sequence[str]) -> bool:
    done = {
        str(r.get("name")).lower() for r in scan.get("scanner_runs") or [] if r.get("status") == "completed"
    }
    return bool(scanners) and all(SCANNER_RUNS.get(name.lower()) in done for name in scanners)


def presence(
    row: Mapping[str, Any], scan: Mapping[str, Any], seen: Observed, *, default_branch: bool
) -> Presence:
    """``row``: a ``notify_seen`` row or a ticket member: aliases, scanners, scan_kind, place."""
    aliases = set(row.get("aliases") or [])
    if aliases & seen.keys:
        return "present"
    could_report = (
        kind_of(scan) == "repository"
        and default_branch
        and normalize_status(scan.get("status")) is ScanState.COMPLETED
        and row.get("scan_kind") == "repository"  # a repository scan says nothing about a live finding
        and _ran_again(scan, row.get("scanners") or [])
    )
    hidden = aliases & seen.suppressed or row.get("place") in seen.unsure_places
    return "unknown" if hidden or seen.truncated or not could_report else "absent"
