"""Scan profiles and the server-side release gate (SIE spec §7.1, §16, §14.3).

Profiles are read-only over the API: they live in version control
(``rules/profiles/scan_profiles.yml``) so every change is reviewed.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from engines.triage.evidence_gate import CONFIRMED_QUERY
from services.access_matrix import access_changes
from services.release_gate import DEFAULT_POLICY, evaluate_gate
from services.scan_profiles import UnknownProfileError, get_profile, load_profiles

router = APIRouter(tags=["policies"])

_GATE_FINDINGS_CAP = 20_000


@router.get("/policies")
async def list_scan_profiles() -> dict[str, Any]:
    return {
        "data": [p.model_dump(mode="json") for p in load_profiles().values()],
        "meta": {"source": "rules/profiles/scan_profiles.yml", "default_gate": DEFAULT_POLICY},
    }


@router.get("/policies/profiles/{profile_name}")
async def get_scan_profile(profile_name: str) -> dict[str, Any]:
    try:
        return get_profile(profile_name).model_dump(mode="json")
    except UnknownProfileError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/scans/detail/{scan_id}/gate")
async def get_release_gate(scan_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    """Deterministic pass/fail for CI and agents; never influenced by an LLM."""
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    policy: dict[str, Any] = {}
    if scan.get("profile"):
        try:
            policy = get_profile(scan["profile"]).gate.model_dump()
            policy["fail_on_severities"] = list(policy["fail_on_severities"])
        except UnknownProfileError:
            policy = {}  # profile removed since the scan ran: fall back to the default gate
    # Also read what a person dismissed (reported as exempted) and what only an
    # LLM demoted: a model's opinion must not open the gate.
    considered = {"$or": [CONFIRMED_QUERY, {"triage_status": "false_positive"}, {"review_source": "llm"}]}
    findings = await db.vulnerabilities.find({"scan_id": scan_id, **considered}, {"_id": 0}).to_list(
        _GATE_FINDINGS_CAP
    )
    return evaluate_gate(scan, findings, policy, access=await access_changes(db, scan))
