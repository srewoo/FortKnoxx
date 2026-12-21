"""Contextual risk prioritisation (SIE spec §9.4).

Repository risk context (exposure, data sensitivity, criticality) is set by
people; scores are computed deterministically from it plus EPSS / CISA KEV.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from pymongo import UpdateOne

from api import deps
from engines.triage.evidence_gate import CONFIRMED_QUERY
from services.audit_writer import record_audit
from services.contextual_risk import WEIGHTS, prioritize

router = APIRouter(tags=["risk"])

_MAX_FINDINGS = 20_000


class RiskContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exposure: Literal["internet_facing", "partner", "internal", "isolated"] = "internal"
    data_sensitivity: Literal["regulated", "confidential", "internal", "public"] = "internal"
    asset_criticality: Literal["critical", "high", "medium", "low"] = "medium"


@router.put("/repositories/{repo_id}/risk-context")
async def set_risk_context(repo_id: str, payload: RiskContextRequest, db=Depends(deps.get_db)) -> dict[str, Any]:
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status_code=404, detail="Repository not found")
    context = payload.model_dump()
    await db.repositories.update_one({"id": repo_id}, {"$set": {"risk_context": context}})
    await record_audit(action="repository.risk_context_set", target_type="repository", target_id=repo_id, diff=context)
    return {"repo_id": repo_id, "risk_context": context}


@router.post("/scans/detail/{scan_id}/prioritize")
async def prioritize_scan_findings(
    scan_id: str,
    limit: int = Query(default=25, ge=1, le=200),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    """Score every confirmed finding of a scan, persist the scores, return the top ``limit``."""
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    repo = await db.repositories.find_one({"id": scan.get("repo_id")}, {"_id": 0}) or {}
    context = repo.get("risk_context") or {}
    findings = await db.vulnerabilities.find({"scan_id": scan_id, **CONFIRMED_QUERY}, {"_id": 0}).to_list(_MAX_FINDINGS)
    ranked = await prioritize(findings, context, db=db)
    ops = [
        UpdateOne(
            {"id": f["id"]},
            {"$set": {"risk_score": f["risk_score"], "risk_factors": f["risk_factors"], "kev": f["kev"]}},
        )
        for f in ranked
        if f.get("id")
    ]
    if ops:
        await db.vulnerabilities.bulk_write(ops, ordered=False)
    return {
        "scan_id": scan_id,
        "risk_context": context,
        "weights": WEIGHTS,
        "scored": len(ranked),
        "kev_count": sum(1 for f in ranked if f["kev"]),
        "data": ranked[:limit],
    }
