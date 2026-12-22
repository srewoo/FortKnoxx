"""EPSS (Exploit Prediction Scoring System) lookups from first.org, cached 24 h in Mongo."""

from __future__ import annotations

import datetime as dt
import logging

import httpx

logger = logging.getLogger(__name__)

EPSS_API = "https://api.first.org/data/v1/epss"
_EPSS_CACHE_COLLECTION = "epss_cache"
_EPSS_TTL_HOURS = 24


async def epss_for_cve(cve_id: str, *, db=None, client: httpx.AsyncClient | None = None) -> float:
    """Return the EPSS score for ``cve_id`` (0–1). Cached for 24h.

    Returns 0.0 when the CVE is unknown to FIRST or the network call fails —
    we never block scoring on EPSS availability.
    """
    if not cve_id or not cve_id.upper().startswith("CVE-"):
        return 0.0

    # Cache lookup.
    if db is not None:
        try:
            doc = await db[_EPSS_CACHE_COLLECTION].find_one({"_id": cve_id})
        except Exception as exc:
            logger.debug("EPSS cache read failed: %s", exc)
            doc = None
        if doc:
            ts = doc.get("fetched_at")
            if (
                isinstance(ts, dt.datetime)
                and (dt.datetime.now(dt.UTC) - ts).total_seconds() < _EPSS_TTL_HOURS * 3600
            ):
                return float(doc.get("score", 0.0))

    own_client = client is None
    client = client or httpx.AsyncClient(timeout=5.0)
    try:
        resp = await client.get(EPSS_API, params={"cve": cve_id})
        resp.raise_for_status()
        data = resp.json().get("data") or []
        score = float(data[0]["epss"]) if data else 0.0
    except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
        logger.debug("EPSS fetch failed for %s: %s", cve_id, exc)
        score = 0.0
    finally:
        if own_client:
            await client.aclose()

    if db is not None:
        try:
            await db[_EPSS_CACHE_COLLECTION].update_one(
                {"_id": cve_id},
                {"$set": {"score": score, "fetched_at": dt.datetime.now(dt.UTC)}},
                upsert=True,
            )
        except Exception as exc:
            logger.debug("EPSS cache write failed: %s", exc)
    return score
