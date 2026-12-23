"""The custom LLM endpoint: any OpenAI-compatible API, by URL and key."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from api.routes.api_keys import forget_llm_clients
from llm.custom_endpoint import (
    CUSTOM_LABEL,
    CUSTOM_PROVIDER,
    EndpointConfig,
    EndpointError,
    check_endpoint,
    list_models,
    normalise_base_url,
)
from settings.custom_endpoint import delete_endpoint, load_endpoint, save_endpoint

router = APIRouter(tags=["settings"])
logger = logging.getLogger(__name__)

_PRINTABLE = r"^[\x21-\x7e]+$"


class EndpointRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    base_url: str = Field(min_length=1, max_length=2048)
    # Leave out to use the saved key; required when the URL changes.
    api_key: str | None = Field(default=None, min_length=1, max_length=4096, pattern=_PRINTABLE)


class SaveEndpointRequest(EndpointRequest):
    model: str = Field(min_length=1, max_length=200, pattern=_PRINTABLE)


def _view(config: EndpointConfig | None) -> dict[str, Any]:
    if config is None:
        return {"configured": False, "base_url": None, "model": None, "key_hint": None}
    hint = f"…{config.api_key[-4:]}" if len(config.api_key) >= 12 else "…"
    return {"configured": True, "base_url": config.base_url, "model": config.model, "key_hint": hint}


async def _resolve(payload: EndpointRequest, manager: Any, model: str = "") -> EndpointConfig:
    base_url = normalise_base_url(payload.base_url)
    if payload.api_key:
        return EndpointConfig(base_url=base_url, api_key=payload.api_key, model=model)
    saved = await load_endpoint(manager)
    # Reusing the key for a new URL would send it to a host it wasn't given for.
    if saved is None or saved.base_url != base_url:
        raise EndpointError("Enter the API key: it is required for a new API URL")
    return EndpointConfig(base_url=base_url, api_key=saved.api_key, model=model)


@router.get("/settings/custom-llm")
async def get_custom_llm(manager=Depends(deps.get_settings_manager)) -> dict[str, Any]:
    """The saved endpoint. Only the last 4 characters of the key are returned."""
    return _view(await load_endpoint(manager))


@router.post("/settings/custom-llm/models")
async def list_custom_llm_models(
    payload: EndpointRequest, manager=Depends(deps.get_settings_manager)
) -> dict[str, list[str]]:
    """Ask the endpoint which models this key can use. Saves nothing."""
    try:
        return {"data": await list_models(await _resolve(payload, manager))}
    except EndpointError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/settings/custom-llm")
async def save_custom_llm(
    payload: SaveEndpointRequest, manager=Depends(deps.get_settings_manager)
) -> dict[str, Any]:
    """Send one tiny completion with these settings; save them only if it works."""
    try:
        config = await _resolve(payload, manager, payload.model)
        await check_endpoint(config)
    except EndpointError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await save_endpoint(manager, config)
    forget_llm_clients()
    logger.info("Custom LLM endpoint saved")
    return _view(config)


@router.delete("/settings/custom-llm", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
async def remove_custom_llm(manager=Depends(deps.get_settings_manager)) -> Response:
    await delete_endpoint(manager)
    forget_llm_clients()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/ai/providers")
async def list_ai_providers(
    manager=Depends(deps.get_settings_manager), orchestrator=Depends(deps.get_llm_orchestrator)
) -> dict[str, Any]:
    """For the AI-fix picker: extra choices, and which providers have a key.

    No URL or key, so developers may read it.
    """
    saved = await load_endpoint(manager)
    extra = [{"provider": CUSTOM_PROVIDER, "label": CUSTOM_LABEL, "model": saved.model}] if saved else []
    usable = await orchestrator.get_available_providers() if orchestrator else {}
    return {"data": extra, "available": [name for name, ok in usable.items() if ok]}
