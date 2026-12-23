"""Storage for the custom LLM endpoint.

URL, key and model are one encrypted document, so a half-updated endpoint
(new URL, old key) can never be read back.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import Any

from llm.custom_endpoint import EndpointConfig

from .models import SettingCategory

logger = logging.getLogger(__name__)

_CATEGORY, _KEY = SettingCategory.LLM_API_KEYS, "custom_llm_endpoint"


async def load_endpoint(manager: Any) -> EndpointConfig | None:
    raw = await manager.get_setting(_CATEGORY, _KEY)
    if not raw:
        return None
    try:
        return EndpointConfig(**json.loads(raw))
    except (TypeError, ValueError):
        logger.error("The stored custom LLM endpoint is unreadable")
        return None


async def save_endpoint(manager: Any, config: EndpointConfig) -> None:
    await manager.set_setting(_CATEGORY, _KEY, json.dumps(asdict(config)), encrypt=True)


async def delete_endpoint(manager: Any) -> None:
    await manager.delete_setting(_CATEGORY, _KEY)
