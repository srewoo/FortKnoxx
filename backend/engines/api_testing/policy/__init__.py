"""Intended-policy extraction (PRD B2): what the code says access *should* be.

``extract_policies(repo)`` -> one ``IntendedPolicy`` per route (auth, roles,
ownership check, each with file/line evidence). ``policy_verdicts`` joins that
with confirmed live findings and an access matrix into FKX-POL-001/002/003;
``static_leads`` lists untested ID-bearing routes with no visible check as
``needs_review`` leads (never confirmed findings).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .extract import extract_policies, id_params
from .model import CodeSpan, Evidence, Handler, IntendedPolicy
from .verdicts import policy_verdicts, static_leads

__all__ = [
    "CodeSpan", "Evidence", "Handler", "IntendedPolicy", "extract_policies", "id_params",
    "policy_findings", "policy_verdicts", "static_leads",
]


def policy_findings(
    repo_path: str,
    live_findings: Iterable[Mapping[str, object]] | None = None,
    access_matrix: Mapping[tuple[str, str, str], str] | None = None,
) -> list[dict[str, Any]]:
    """One-call entry point. Without live results (``None``) only static leads are returned."""
    policies = extract_policies(repo_path)
    if live_findings is None and not access_matrix:
        return static_leads(policies)
    live = list(live_findings or [])
    verdicts = policy_verdicts(policies, live, access_matrix)
    return verdicts + static_leads(p for p in policies if not _covered(p, verdicts))


def _covered(p: IntendedPolicy, verdicts: list[dict[str, Any]]) -> bool:
    return any(v["url"] == p.route.template and v["method"] == p.route.method for v in verdicts)
