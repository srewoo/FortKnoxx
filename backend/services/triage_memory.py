"""Use what people decided about earlier findings: per finding, and per scanner rule."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from engines.triage.advisories import is_dependency
from engines.triage.placeholder_secrets import is_secret_finding
from services.finding_store import COLLECTIONS
from services.finding_triage import TriageStatus as T

_CARRIED = (
    "triage_status",
    "triage_owner",
    "triage_reason",
    "triage_due_date",
    "triage_updated_at",
    "risk_acceptance",
)
# A resolved finding that shows up again is news, so RESOLVED isn't carried over.
_KEEP = frozenset(
    s.value for s in (T.FALSE_POSITIVE, T.ACCEPTED_RISK, T.EXPIRY_REVIEW, T.CONFIRMED, T.REMEDIATION)
)
_REAL = frozenset(s.value for s in (T.CONFIRMED, T.REMEDIATION, T.RESOLVED, T.ACCEPTED_RISK, T.EXPIRY_REVIEW))
_MAX_DECISIONS = 5000
NOISY_MIN_DECISIONS = 5
NOISY_RATE = 0.8

_FIELDS = {
    "_id": 0,
    "fingerprint": 1,
    "detected_by": 1,
    "rule_id": 1,
    "category": 1,
    **dict.fromkeys(_CARRIED, 1),
}


async def load_decisions(db: Any, repo_id: str | None = None) -> list[dict[str, Any]]:
    """The latest human decision per finding identity."""
    query: dict[str, Any] = {"triage_updated_at": {"$exists": True}, "fingerprint": {"$exists": True}}
    if repo_id:
        query["repo_id"] = repo_id
    rows: list[dict[str, Any]] = []
    for name in COLLECTIONS:
        rows += await db[name].find(query, _FIELDS).sort("triage_updated_at", -1).to_list(_MAX_DECISIONS)
    rows.sort(key=lambda row: str(row["triage_updated_at"]), reverse=True)
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        latest.setdefault(row["fingerprint"], row)
    return list(latest.values())


def _rule(finding: dict[str, Any]) -> tuple[str, str]:
    return str(finding.get("detected_by") or "unknown"), str(
        finding.get("rule_id") or finding.get("category") or ""
    )


def _can_be_noise(finding: dict[str, Any]) -> bool:
    """A rule's record says nothing about packages and secrets, nor about findings with proof."""
    if is_dependency(finding) or is_secret_finding(finding):
        return False
    if any(finding.get(k) for k in ("verified", "kev", "reachable", "runtime_verified")):
        return False
    if (finding.get("dataflow") or {}).get("status") == "confirmed":
        return False
    # Semgrep and ESLint keep the rule in the category; elsewhere that is only a broad topic.
    return bool(finding.get("rule_id")) or any(c in str(finding.get("category") or "") for c in "./")


def rule_accuracy(decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """False-positive rate per scanner rule, noisiest first."""
    counts: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    for decision in decisions:
        status = decision.get("triage_status")
        if status == T.FALSE_POSITIVE.value:
            counts[_rule(decision)][0] += 1
        elif status in _REAL:
            counts[_rule(decision)][1] += 1
    rows = [
        {
            "scanner": scanner,
            "rule": rule,
            "false_positives": wrong,
            "real": real,
            "false_positive_rate": round(wrong / (wrong + real), 3),
            "noisy": wrong + real >= NOISY_MIN_DECISIONS and wrong / (wrong + real) >= NOISY_RATE,
        }
        for (scanner, rule), (wrong, real) in counts.items()
    ]
    return sorted(
        rows, key=lambda r: (-r["false_positive_rate"], -r["false_positives"], r["scanner"], r["rule"])
    )


def apply_decisions(findings: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> int:
    """Copy earlier decisions onto the same findings and demote noisy rules; returns how many matched."""
    by_id = {d["fingerprint"]: d for d in decisions}
    noisy = {(r["scanner"], r["rule"]): r for r in rule_accuracy(decisions) if r["noisy"]}
    carried = 0
    for finding in findings:
        decision = by_id.get(finding.get("fingerprint"))
        if decision and decision.get("triage_status") in _KEEP:
            finding.update({k: decision[k] for k in _CARRIED if decision.get(k) is not None})
            carried += 1
        elif _can_be_noise(finding) and (rule := noisy.get(_rule(finding))):
            total = rule["false_positives"] + rule["real"]
            finding["review_hint"] = (
                f"this rule was wrong {rule['false_positives']} of {total} times in this repository"
            )
    return carried
