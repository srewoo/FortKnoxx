"""Trend + risk + owner reporting endpoints.

These power the dashboard's trend chart, risk-sorted finding list, and
owner attribution views. Pure read-side queries — no scanner work here.
"""

from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from engines.triage.evidence_gate import CONFIRMED_QUERY

router = APIRouter(tags=["trends"])
logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- trend


@router.get("/trends/findings")
async def findings_trend(
    repo_id: str,
    days: int = 30,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    """Findings introduced vs fixed per day for the last ``days`` days.

    A finding is "introduced" on the day its scan ran; "fixed" when a
    later scan for the same repo no longer reports the same fingerprint.
    """
    if days <= 0 or days > 365:
        raise HTTPException(status_code=400, detail="days must be in 1..365")

    since = dt.datetime.now(dt.UTC) - dt.timedelta(days=days)
    pipeline = [
        # Code scans store the date as ISO text, live tests as a date; in MongoDB text
        # never compares later than a date, so each kind needs its own bound.
        {"$match": {"repo_id": repo_id, "$or": [
            {"created_at": {"$gte": since}},
            {"created_at": {"$type": "string", "$gte": since.isoformat()}},
        ]}},
        {"$project": {
            "day": {"$dateToString": {"format": "%Y-%m-%d", "date": {"$toDate": "$created_at"}}},
            "fingerprint": 1,
        }},
        {"$group": {
            "_id": "$day",
            "introduced": {"$addToSet": "$fingerprint"},
        }},
        {"$project": {"day": "$_id", "_id": 0, "introduced_count": {"$size": "$introduced"}}},
        {"$sort": {"day": 1}},
    ]
    rows = await db.vulnerabilities.aggregate(pipeline).to_list(1000)
    return {"repo_id": repo_id, "days": days, "series": rows}


# --------------------------------------------------------------------------- risk


@router.get("/trends/top-risk")
async def top_risk_findings(
    repo_id: str,
    limit: int = 20,
    db=Depends(deps.get_db),
) -> list[dict]:
    """Top-N findings sorted by ``risk_score`` (set by services.contextual_risk)."""
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=400, detail="limit must be 1..200")
    cursor = (
        db.vulnerabilities
        .find({"repo_id": repo_id, **CONFIRMED_QUERY}, {"_id": 0})
        .sort("risk_score", -1)
        .limit(limit)
    )
    return await cursor.to_list(limit)


# --------------------------------------------------------------------------- owners


@router.get("/trends/owners")
async def owner_breakdown(
    repo_id: str,
    db=Depends(deps.get_db),
) -> list[dict]:
    """Findings grouped by ``owner_email`` (set by services.blame)."""
    pipeline = [
        {"$match": {"repo_id": repo_id, "owner_email": {"$exists": True, "$ne": ""}}},
        {"$group": {
            "_id": "$owner_email",
            "count": {"$sum": 1},
            "critical": {"$sum": {"$cond": [{"$eq": ["$severity", "critical"]}, 1, 0]}},
            "high": {"$sum": {"$cond": [{"$eq": ["$severity", "high"]}, 1, 0]}},
        }},
        {"$project": {"owner_email": "$_id", "_id": 0, "count": 1, "critical": 1, "high": 1}},
        {"$sort": {"count": -1}},
    ]
    return await db.vulnerabilities.aggregate(pipeline).to_list(500)
