"""POST /ai/fix-recommendation: LLM-written fix guidance for one finding."""

from __future__ import annotations

import logging
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from api.schemas import AIFixRequest
from services.finding_store import locate
from services.result_safety import lint_llm_code

router = APIRouter(tags=["ai"])
logger = logging.getLogger(__name__)


def _orchestrator(db, settings_manager):
    shared = deps.get_llm_orchestrator()
    if shared is not None:
        return shared
    from llm.orchestrator import LLMOrchestrator

    return LLMOrchestrator(db=db, settings_manager=settings_manager)


@router.post("/ai/fix-recommendation")
async def get_ai_fix_recommendation(
    request: AIFixRequest,
    db=Depends(deps.get_db),
    settings_manager=Depends(deps.get_settings_manager),
):
    located = await locate(db, {"id": request.vulnerability_id})
    if not located:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln = located[1]
    orchestrator = _orchestrator(db, settings_manager)
    # Unknown or legacy model ids are migrated to the provider's current default.
    model = request.model or orchestrator.get_default_model(request.provider)
    try:
        response = await orchestrator.generate_vulnerability_fix(
            provider=request.provider, model=model, vulnerability=vuln
        )
    except Exception as exc:
        logger.exception("AI fix generation failed for %s", request.vulnerability_id)
        raise HTTPException(status_code=502, detail="AI provider request failed") from exc

    # PoC linter: generated code is stored with warnings and never executed.
    target_host = urlparse(str(vuln.get("url") or "")).hostname
    safety_warnings = lint_llm_code(response or "", markdown=True, allowed_hosts={target_host} - {None})
    await db.vulnerabilities.update_one(
        {"id": request.vulnerability_id},
        {"$set": {"fix_recommendation": response, "fix_recommendation_safety": safety_warnings}},
    )
    return {
        "vulnerability_id": request.vulnerability_id,
        "provider": request.provider,
        "model": request.model,
        "recommendation": response,
        "safety_warnings": safety_warnings,
        # Advice is prose, so there is no patch to apply or re-scan.
        "verification": {
            "verified": False,
            "status": "not_checked",
            "reason": "This is written advice, not a patch, so nothing about it was checked",
        },
    }
