"""The repository's own ignore rules, as one step of refinement."""

from __future__ import annotations

from engines.triage.hidden import removed


def _ignore_rules(vulns: list[dict], repo_path: str) -> tuple[list[dict], list[dict], list[dict]]:
    """The repository's own .fortknoxx/ignore.yml; matches go to ``suppressed`` with the justification."""
    from engines.triage.cwe_map import canonical_cwe_family
    from engines.triage.ignore import IGNORE_FILE, apply_ignore_rules

    for vuln in vulns:
        vuln.setdefault("cwe_family", canonical_cwe_family(str(vuln.get("cwe") or "") or None))
    kept, meta = apply_ignore_rules(vulns, repo_path)
    problems = [{"scanner": IGNORE_FILE, "reason": why, "kind": "config"} for why in meta["invalid"]]
    return kept, [_ignored(match) for match in meta["suppressed"]], problems


def _storable(rule: dict) -> str:
    """The rule's reason, short and valid UTF-8: the repository wrote it, and it is stored per finding."""
    reason = str(rule.get("justification") or rule.get("reason") or "no reason given")
    return reason[:500].encode("utf-8", "replace").decode("utf-8")


def _ignored(match: dict) -> dict:
    """Muted by an inline comment or by a rule of ignore.yml."""
    finding, rule = match["finding"], match.get("rule") or {}
    if finding.get("inline_suppressed") and not (rule.get("fingerprint") or rule.get("cwe_family")):
        why = f"inline comment: {finding.get('inline_suppression') or 'no text recorded'}"
        return removed(finding, "inline_comment", why)
    why = f"ignore.yml: {_storable(rule)}"
    return removed(finding, "ignore_rule", why)
