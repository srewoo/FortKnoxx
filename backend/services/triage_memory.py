"""Use what people decided about earlier findings: per finding, and per scanner rule."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from engines.triage import evidence_gate
from engines.triage.advisories import is_dependency
from engines.triage.placeholder_secrets import is_secret_finding
from services.contextual_risk import cve_of
from services.finding_store import FINDINGS, PULL_REQUEST_FINDINGS
from services.finding_triage import TriageStatus as T
from services.finding_triage import pending_dismissal, settled_status
from services.release_gate import DEFAULT_POLICY, would_fail_gate

_CARRIED = (
    "triage_status",
    "triage_owner",
    "triage_reason",
    "triage_due_date",
    "triage_updated_at",
    "risk_acceptance",
    "dismissal",
)
# A resolved finding that shows up again is news, so RESOLVED isn't carried over.
_KEEP = frozenset(
    s.value for s in (T.FALSE_POSITIVE, T.ACCEPTED_RISK, T.EXPIRY_REVIEW, T.CONFIRMED, T.REMEDIATION)
)
_REAL = frozenset(s.value for s in (T.CONFIRMED, T.REMEDIATION, T.RESOLVED, T.ACCEPTED_RISK, T.EXPIRY_REVIEW))
_MAX_DECISIONS = 5000
# What the release gate blocks by default: a rule's record never moves these out of the list.
_NEVER_DEMOTED = frozenset({"critical", "high"})
NOISY_MIN_DECISIONS = 5
NOISY_RATE = 0.8

_FIELDS = {
    "_id": 0,
    "fingerprint": 1,
    "detected_by": 1,
    "rule_id": 1,
    "category": 1,
    "carried_from": 1,
    **dict.fromkeys(_CARRIED, 1),
}


async def _decided(db: Any, collection: str, query: dict[str, Any]) -> list[dict[str, Any]]:
    cursor = db[collection].find(query, _FIELDS).sort("triage_updated_at", -1)
    return await cursor.to_list(_MAX_DECISIONS)


def _when(row: dict[str, Any]) -> str:
    return str(row["triage_updated_at"])


def _not_copies(pulls: list[dict[str, Any]], main: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pull request rows, without those that only repeat a decision the repository has as new or newer."""
    known: dict[str, str] = {}
    for row in sorted(main, key=_when):
        known.update({key: _when(row) for key in (row["fingerprint"], row.get("carried_from")) if key})
    return [r for r in pulls if not ((old := r.get("carried_from")) in known and _when(r) <= known[old])]


async def load_decisions(db: Any, repo_id: str | None = None) -> list[dict[str, Any]]:
    """The latest human decision per finding identity."""
    query: dict[str, Any] = {"triage_updated_at": {"$exists": True}, "fingerprint": {"$exists": True}}
    if repo_id:
        query["repo_id"] = repo_id
    main = await _decided(db, FINDINGS, query)
    rows = main + _not_copies(await _decided(db, PULL_REQUEST_FINDINGS, query), main)
    rows.sort(key=_when, reverse=True)
    # A decision the repository carried to a new identity must not be found under the old one again.
    # A pull request can't retire one: its author chooses what the code around the finding says.
    carried = {row.get("carried_from") for row in main}
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["fingerprint"] not in carried:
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
        status = settled_status(decision)  # asking is not yet judging the rule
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


def _could_block(finding: dict[str, Any], policy: dict[str, Any] | None) -> bool:
    """Blocks the gate, or would if a CVE nobody could look up turned out to be known-exploited."""
    # The gate never sees what the evidence gate is about to set aside (test code, dev-only packages).
    if evidence_gate.enabled() and evidence_gate.review_reason(finding):
        return False
    fail_on_kev = {**DEFAULT_POLICY, **(policy or {})}["fail_on_kev"]
    unknown_kev = fail_on_kev and finding.get("kev") is None and cve_of(finding) is not None
    return unknown_kev or would_fail_gate(finding, policy)


def _unreviewed(decision: dict[str, Any]) -> bool:
    """A "false positive" that one person settled alone."""
    state = (decision.get("dismissal") or {}).get("state")
    return state == "not_required" and decision.get("triage_status") == T.FALSE_POSITIVE.value


def _noisy_rules(decisions: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(r["scanner"], r["rule"]): r for r in rule_accuracy(decisions) if r["noisy"]}


def _inherited(
    finding: dict[str, Any], decision: dict[str, Any], policy: dict[str, Any] | None
) -> dict[str, Any]:
    """What ``finding`` takes over from the decision about its earlier self; empty if nothing."""
    carried = {k: decision[k] for k in _CARRIED if decision.get(k) is not None}
    if pending_dismissal(decision) and decision.get("triage_status") == T.RESOLVED.value:
        # "Fixed" is disproved by being here again; what stood before the request still stands.
        previous = settled_status(decision)
        carried.pop("dismissal")
        return {**carried, "triage_status": previous} if previous in _KEEP else {}
    if (decision.get("dismissal") or {}).get("state") == "not_required" and _could_block(finding, policy):
        return {}  # nobody reviewed it, and now it would block
    return carried if decision.get("triage_status") in _KEEP else {}


def _earlier(finding: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The newest decision about this finding, also one stored under its earlier identity."""
    decision = by_id.get(finding.get("fingerprint"))
    legacy = by_id.get(finding.get("legacy_fingerprint"))
    if not legacy or _rule(legacy) != _rule(finding):
        return decision
    finding["carried_from"] = finding["legacy_fingerprint"]
    if decision and str(decision.get("triage_updated_at")) >= str(legacy.get("triage_updated_at")):
        return decision
    return legacy


def apply_decisions(
    findings: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    policy: dict[str, Any] | None = None,
) -> int:
    """Copy earlier decisions onto the same findings and flag noisy rules; returns how many matched.

    A noisy rule only adds a hint to a critical or high finding. Lower ones move to
    review, marked so that a gate with a stricter policy still reads them.
    """
    by_id = {d["fingerprint"]: d for d in decisions}
    noisy = _noisy_rules(decisions)
    # Otherwise dismissals nobody had to approve would add up to one that needs approval.
    noisy_when_blocking = _noisy_rules([d for d in decisions if not _unreviewed(d)])
    carried = 0
    for finding in findings:
        decision = _earlier(finding, by_id)
        if decision and (inherited := _inherited(finding, decision, policy)):
            finding.update(inherited)
            carried += 1
        elif _can_be_noise(finding) and (
            rule := (noisy_when_blocking if _could_block(finding, policy) else noisy).get(_rule(finding))
        ):
            total = rule["false_positives"] + rule["real"]
            hint = f"this rule was wrong {rule['false_positives']} of {total} times in this repository"
            finding["noise_hint"] = hint
            if str(finding.get("severity") or "").lower() not in _NEVER_DEMOTED:
                finding["review_hint"] = hint
                finding["review_source"] = "memory"
    return carried
