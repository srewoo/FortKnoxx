"""API key routes: LLM provider keys and scanner tokens.

New keys are checked with their provider first. If any fails, none is saved.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from auth.principal import current_tenant
from services.credential_checks import check_keys
from settings.models import APIKeySetting, UpdateAPIKeysRequest

router = APIRouter(tags=["settings"])
logger = logging.getLogger(__name__)


def forget_llm_clients() -> None:
    """Make the next LLM call pick up the new credentials."""
    orchestrator = deps.get_llm_orchestrator()
    if hasattr(orchestrator, "forget"):
        orchestrator.forget(current_tenant())


def _strip(request: UpdateAPIKeysRequest) -> dict[str, str]:
    """Trim pasted whitespace. Only a truly empty string means "delete"."""
    keys: dict[str, str] = {}
    for name, value in request.model_dump(exclude_none=True).items():
        keys[name] = value.strip()
        if value and not keys[name]:
            raise HTTPException(
                status_code=400, detail={"msg": "Key is blank", "errors": {name: "Key is blank"}}
            )
    return keys


@router.post("/settings/api-keys")
async def update_api_keys(
    request: UpdateAPIKeysRequest,
    settings_manager=Depends(deps.get_settings_manager),
) -> dict[str, Any]:
    """Check, then encrypt and store, LLM provider keys and scanner tokens.

    Pass an empty string to delete a single key. The Snyk token is stored
    unchecked. A rejected key answers 400 with ``detail.errors`` per field.
    """
    keys = _strip(request)
    errors = {name: error for name, error in (await check_keys(keys)).items() if error}
    if errors:
        raise HTTPException(
            status_code=400,
            detail={"msg": f"Nothing was saved. {'. '.join(errors.values())}", "errors": errors},
        )
    try:
        await settings_manager.update_api_keys(APIKeySetting(**keys))
        forget_llm_clients()
        updated = await settings_manager.get_all_settings()
    except Exception as exc:
        logger.exception("Error updating API keys")
        raise HTTPException(status_code=500, detail="Failed to save API keys") from exc
    return {"message": "API keys updated successfully", "updated": updated.model_dump()}


@router.post("/settings/api-keys/verify")
async def verify_saved_api_keys(
    settings_manager=Depends(deps.get_settings_manager),
) -> dict[str, dict[str, str | None]]:
    """Re-check the saved keys. ``results`` maps each one to its error, or null if valid."""
    return {"results": await check_keys(await settings_manager.get_api_keys())}


@router.get("/settings/api-keys")
async def get_api_keys_values(
    settings_manager=Depends(deps.get_settings_manager),
) -> dict[str, Any]:
    """Masked key values for the admin UI: the first 8 characters at most."""
    try:
        keys = await settings_manager.get_api_keys()
    except Exception as exc:
        logger.exception("Error getting API key values")
        raise HTTPException(status_code=500, detail="Failed to read API keys") from exc
    return {"keys": {n: (f"{v[:8]}…" if len(v) > 8 else "…") if v else None for n, v in keys.items()}}
