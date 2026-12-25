"""A stable identity for a live finding, so a decision about it survives the next scan.

Built from the check, the method, the route template and the parameter: a live
finding has no source lines to anchor it, and object ids change between scans.
It is stored in the same ``fingerprint`` field as a code finding's identity, so
triage memory treats both alike.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from engines.api_testing.ledger import heuristic_template
from services.api_catalog import normalise
from services.triage_memory import apply_decisions, load_decisions

logger = logging.getLogger(__name__)

_AS_USER = re.compile(r" \(as [^)]*\)$")
_INDEX = re.compile(r"\[\d+\]")
_DISMISSED = frozenset({"false_positive", "accepted_risk"})


def _check(finding: dict[str, Any]) -> str:
    if plugin := finding.get("zap_plugin_id"):
        return f"zap|{plugin}|{finding.get('title')}"
    if template := finding.get("template_id"):
        return f"nuclei|{template}|{finding.get('matcher_name') or ''}"
    if rule := finding.get("rule_id") or finding.get("test_id"):
        return str(rule)
    title = _AS_USER.sub("", str(finding.get("title") or ""))
    return f"{finding.get('category')}|{finding.get('type') or ''}|{title}"


def _route(path: str, templatize: Callable[[str], str] | None) -> str:
    """Ids become ``{id}``. A known route is used only where it replaces something that looks like an id:
    merging two literal paths would let a decision about one hide a finding on the other."""
    fallback = heuristic_template(path)
    known = templatize(path) if templatize else fallback
    parts, given = known.split("/"), path.split("/")
    if len(parts) == len(given) and all(
        any(c.isdigit() for c in value)
        for part, value in zip(parts, given, strict=True)
        if part.startswith("{")
    ):
        return normalise(known)
    return normalise(fallback)


def live_fingerprint(finding: dict[str, Any], templatize: Callable[[str], str] | None = None) -> str:
    evidence = finding.get("evidence")
    seen = evidence if isinstance(evidence, dict) else {}
    endpoint = str(seen.get("endpoint") or "")
    method = str(finding.get("method") or endpoint.partition(" ")[0] or "GET").upper()
    path = urlsplit(str(finding.get("url") or finding.get("file_path") or "")).path or "/"
    param = str(finding.get("param") or _INDEX.sub("[]", str(seen.get("location") or "")))
    raw = f"live|{_check(finding)}|{method}|{_route(path, templatize)}|{param}"
    if strength := _evidence_strength(finding):
        raw += f"|{strength}"  # "this lead is noise" is not a decision about stronger evidence of it
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _evidence_strength(finding: dict[str, Any]) -> str:
    outcome = finding.get("proof_outcome")
    if outcome == "confirmed" or (outcome is None and finding.get("runtime_verified")):
        return "proven"
    return "likely" if outcome == "likely" else ""


async def earlier_decisions(db: Any, repo_id: str) -> list[dict[str, Any]]:
    """What people decided about this repository's findings. Rollback: FORTKNOXX_TRIAGE_MEMORY=0."""
    if os.environ.get("FORTKNOXX_TRIAGE_MEMORY", "1") == "0":
        return []
    try:
        return await load_decisions(db, repo_id)
    except Exception:  # noqa: BLE001 - without the memory findings are shown again, which is the safe side
        logger.exception("Could not load earlier triage decisions")
        return []


def remember(
    findings: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    templatize: Callable[[str], str] | None = None,
) -> None:
    """Give each finding its identity and copy the decisions already made about it."""
    for finding in findings:
        finding["fingerprint"] = live_fingerprint(finding, templatize)
    apply_decisions(findings, decisions)
    _point_out_dismissed_leads(findings, decisions, templatize)


def _point_out_dismissed_leads(
    findings: list[dict[str, Any]], decisions: list[dict[str, Any]], templatize: Callable[[str], str] | None
) -> None:
    dismissed = {d["fingerprint"] for d in decisions if d.get("triage_status") in _DISMISSED}
    for finding in findings:
        if not _evidence_strength(finding) or "triage_status" in finding:
            continue
        lead = {**finding, "proof_outcome": None, "runtime_verified": False}
        if live_fingerprint(lead, templatize) in dismissed:
            finding["review_hint"] = "a weaker lead here was dismissed earlier; this one has more evidence"
