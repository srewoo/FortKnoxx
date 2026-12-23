"""Scan profiles and the server-side release gate (SIE spec §7.1, §16, §14.3).

Profiles are read-only over the API: they live in version control
(``rules/profiles/scan_profiles.yml``) so every change is reviewed.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from services.release_gate import DEFAULT_POLICY
from services.scan_profiles import UnknownProfileError, get_profile, load_profiles
from services.scan_verdict import verdict

router = APIRouter(tags=["policies"])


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
    return await verdict(db, scan)
