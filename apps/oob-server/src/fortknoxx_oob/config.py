"""Environment-driven settings, validated at startup."""

from __future__ import annotations

import os
from dataclasses import dataclass

MAX_SESSION_TTL_S = 24 * 3600


def _int(env: dict[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be an integer, got {raw!r}") from exc


def _float(env: dict[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a number, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    registration_tokens: tuple[str, ...] = ()
    public_base: str = "http://127.0.0.1:8080"
    domain: str | None = None
    default_session_ttl_s: int = 3600
    max_session_ttl_s: int = MAX_SESSION_TTL_S
    interaction_ttl_s: int = 3600
    max_sessions: int = 1000
    max_payloads_per_session: int = 1000
    max_interactions_per_session: int = 500
    max_body_bytes: int = 4096
    purge_interval_s: float = 30.0
    cid_rate_per_s: float = 5.0
    cid_burst: int = 20
    ip_rate_per_s: float = 20.0
    ip_burst: int = 100
    max_rate_keys: int = 10_000
    host: str = "0.0.0.0"  # noqa: S104 - container service, bound behind a proxy
    port: int = 8080

    def validate(self) -> None:
        if not 0 < self.default_session_ttl_s <= self.max_session_ttl_s:
            raise ValueError("default session TTL must be within (0, max TTL]")
        if self.max_session_ttl_s > MAX_SESSION_TTL_S:
            raise ValueError("max session TTL must not exceed 24h")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = dict(os.environ if env is None else env)
        tokens = tuple(t.strip() for t in e.get("FORTKNOXX_OOB_TOKENS", "").split(",") if t.strip())
        domain = (e.get("FORTKNOXX_OOB_DOMAIN") or "").strip().strip(".").lower() or None
        settings = cls(
            registration_tokens=tokens,
            public_base=(e.get("FORTKNOXX_OOB_PUBLIC_BASE") or cls.public_base).rstrip("/"),
            domain=domain,
            default_session_ttl_s=_int(e, "FORTKNOXX_OOB_SESSION_TTL_S", 3600),
            max_session_ttl_s=min(_int(e, "FORTKNOXX_OOB_MAX_SESSION_TTL_S", MAX_SESSION_TTL_S), MAX_SESSION_TTL_S),
            interaction_ttl_s=_int(e, "FORTKNOXX_OOB_INTERACTION_TTL_S", 3600),
            max_sessions=_int(e, "FORTKNOXX_OOB_MAX_SESSIONS", 1000),
            max_interactions_per_session=_int(e, "FORTKNOXX_OOB_MAX_INTERACTIONS", 500),
            cid_rate_per_s=_float(e, "FORTKNOXX_OOB_CID_RATE_PER_S", 5.0),
            ip_rate_per_s=_float(e, "FORTKNOXX_OOB_IP_RATE_PER_S", 20.0),
            host=e.get("FORTKNOXX_OOB_HOST", "0.0.0.0"),  # noqa: S104
            port=_int(e, "FORTKNOXX_OOB_PORT", 8080),
        )
        settings.validate()
        return settings
