"""Loader for version-controlled scan profiles (``rules/profiles/scan_profiles.yml``).

Profiles are validated once at import-time use and cached; a malformed file
fails loudly instead of silently running an unintended scanner set.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

PROFILES_FILE = Path(__file__).resolve().parents[1] / "rules" / "profiles" / "scan_profiles.yml"


class GatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fail_on_severities: tuple[Literal["critical", "high", "medium", "low"], ...] = ("critical", "high")
    require_complete_scan: bool = True
    fail_on_kev: bool = True


class ScanProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    description: str
    tier: Literal["fast", "deep"]
    required_scanners: tuple[str, ...] = ()
    max_duration_minutes: int = Field(ge=1, le=24 * 60)
    gate: GatePolicy = GatePolicy()


class _ProfilesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    profiles: dict[str, dict]


class UnknownProfileError(KeyError):
    pass


@lru_cache(maxsize=1)
def load_profiles(path: str | None = None) -> dict[str, ScanProfile]:
    raw = yaml.safe_load(Path(path or PROFILES_FILE).read_text(encoding="utf-8"))
    parsed = _ProfilesFile.model_validate(raw)
    return {name: ScanProfile(name=name, **body) for name, body in parsed.profiles.items()}


def get_profile(name: str) -> ScanProfile:
    profiles = load_profiles()
    if name not in profiles:
        raise UnknownProfileError(f"Unknown scan profile {name!r}; expected one of {sorted(profiles)}")
    return profiles[name]
