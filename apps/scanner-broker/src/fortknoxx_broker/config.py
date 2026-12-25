"""Environment-driven settings, validated at startup."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .policy import Profile, default_profiles


def _split(value: str | None) -> tuple[str, ...]:
    return tuple(v.strip().lower() for v in (value or "").split(",") if v.strip())


def _int(env: dict[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    token_hashes: tuple[str, ...]
    scan_work_root: Path
    scan_work_volume: str | None = None
    scan_work_host_root: str | None = None
    require_digest: bool = True
    # Scanner containers must sit on a network that only reaches the targets.
    require_confined_network: bool = True
    max_concurrent: int = 2
    queue_wait_s: int = 30
    docker_bin: str = "docker"
    host: str = "0.0.0.0"  # noqa: S104 - reachable only on the internal broker network
    port: int = 8090
    profiles: dict[str, Profile] = field(default_factory=dict)

    def validate(self) -> None:
        if not self.token_hashes:
            raise ValueError("BROKER_TOKEN_HASHES is empty: refusing to start with no caller allowed")
        for h in self.token_hashes:
            if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise ValueError("BROKER_TOKEN_HASHES must be comma-separated sha256 hex digests")
        if bool(self.scan_work_volume) == bool(self.scan_work_host_root):
            raise ValueError("set exactly one of BROKER_SCAN_WORK_VOLUME or BROKER_SCAN_WORK_HOST_ROOT")
        if self.scan_work_volume and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", self.scan_work_volume):
            raise ValueError("BROKER_SCAN_WORK_VOLUME is not a valid volume name")
        if self.scan_work_host_root and not self.scan_work_host_root.startswith("/"):
            raise ValueError("BROKER_SCAN_WORK_HOST_ROOT must be an absolute host path")
        if self.max_concurrent < 1:
            raise ValueError("BROKER_MAX_CONCURRENT must be at least 1")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = dict(os.environ if env is None else env)
        settings = cls(
            token_hashes=_split(e.get("BROKER_TOKEN_HASHES")),
            scan_work_root=Path(e.get("BROKER_SCAN_WORK_ROOT", "/scan_work")),
            scan_work_volume=(e.get("BROKER_SCAN_WORK_VOLUME") or "").strip() or None,
            scan_work_host_root=(e.get("BROKER_SCAN_WORK_HOST_ROOT") or "").rstrip("/") or None,
            require_digest=e.get("BROKER_REQUIRE_DIGEST", "1") != "0",
            require_confined_network=e.get("BROKER_REQUIRE_CONFINED_NETWORK", "1") != "0",
            max_concurrent=_int(e, "BROKER_MAX_CONCURRENT", 2),
            queue_wait_s=_int(e, "BROKER_QUEUE_WAIT_S", 30),
            docker_bin=e.get("BROKER_DOCKER_BIN", "docker"),
            host=e.get("BROKER_HOST", "0.0.0.0"),  # noqa: S104
            port=_int(e, "BROKER_PORT", 8090),
            profiles=default_profiles(e),
        )
        settings.validate()
        return settings
