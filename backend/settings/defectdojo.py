"""Where to send results in DefectDojo. One encrypted document, so URL and key always belong together."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from .models import SettingCategory

_CATEGORY, _KEY = SettingCategory.SYSTEM, "defectdojo"


@dataclass(frozen=True)
class DefectDojoSettings:
    base_url: str
    api_token: str
    engagement_id: int


async def load(manager: Any) -> DefectDojoSettings | None:
    raw = await manager.get_setting(_CATEGORY, _KEY)
    return DefectDojoSettings(**json.loads(raw)) if raw else None


async def save(manager: Any, settings: DefectDojoSettings) -> None:
    await manager.set_setting(_CATEGORY, _KEY, json.dumps(asdict(settings)), encrypt=True)


async def delete(manager: Any) -> None:
    await manager.delete_setting(_CATEGORY, _KEY)
