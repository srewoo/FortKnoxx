"""Environment-driven settings, validated at startup."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .logging_setup import get_logger

MAX_SESSION_TTL_S = 24 * 3600
_DOMAIN_RE = re.compile(r"(?=.{1,200}$)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")
_TRUE, _FALSE = ("1", "true", "yes", "on"), ("", "0", "false", "no", "off")
# Same set as the backend's egress policy (a backend test keeps them equal).
METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254", "100.100.100.200"})
PUBLIC_BASE_UNREACHABLE = "public_base_unreachable"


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


def _flag(env: dict[str, str], key: str) -> bool:
    raw = (env.get(key) or "").strip().lower()
    if raw not in _TRUE + _FALSE:
        raise ValueError(f"{key} must be 1 or 0, got {raw!r}")
    return raw in _TRUE


def _check_answer_ip(value: str | None) -> None:
    if not value:
        raise ValueError("FORTKNOXX_OOB_DNS_ANSWER_IP is required when DNS is enabled")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"FORTKNOXX_OOB_DNS_ANSWER_IP must be an IP address, got {value!r}") from exc
    address = getattr(address, "ipv4_mapped", None) or address
    # Callbacks must never be sent to a cloud metadata service.
    forbidden = address.is_unspecified or address.is_multicast or address.is_link_local
    if forbidden or str(address) in METADATA_IPS or str(address) == "255.255.255.255":
        raise ValueError(f"FORTKNOXX_OOB_DNS_ANSWER_IP {value} cannot be used as a callback address")
    if not address.is_global:
        get_logger().warning(
            "dns_answer_ip_not_public", extra={"note": "only targets on this network can call back"}
        )


def _is_own_machine_only(base: str) -> bool:
    host = (urlsplit(base).hostname or "").rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False  # a name: whether targets resolve it cannot be known here
    return address.is_loopback or address.is_unspecified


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
    dns_enabled: bool = False
    dns_answer_ip: str | None = None
    dns_port: int = 10053
    dns_ttl: int = 60

    @property
    def warnings(self) -> list[str]:
        """Setup problems a scanner must know before it reads silence as "no callback"."""
        return [PUBLIC_BASE_UNREACHABLE] if _is_own_machine_only(self.public_base) else []

    def validate(self) -> None:
        # Not refused: a target on this same machine is a legitimate test setup.
        for code in self.warnings:
            get_logger().warning(code, extra={"note": "FORTKNOXX_OOB_PUBLIC_BASE only works from this machine"})
        if not 0 < self.default_session_ttl_s <= self.max_session_ttl_s:
            raise ValueError("default session TTL must be within (0, max TTL]")
        if self.max_session_ttl_s > MAX_SESSION_TTL_S:
            raise ValueError("max session TTL must not exceed 24h")
        if self.dns_enabled:
            self._validate_dns()

    def _validate_dns(self) -> None:
        if not self.domain:
            raise ValueError("FORTKNOXX_OOB_DOMAIN is required when DNS is enabled")
        if not _DOMAIN_RE.fullmatch(self.domain):
            raise ValueError(f"FORTKNOXX_OOB_DOMAIN is not a valid domain name: {self.domain!r}")
        _check_answer_ip(self.dns_answer_ip)
        if not 0 < self.dns_port <= 65535:
            raise ValueError("FORTKNOXX_OOB_DNS_PORT must be between 1 and 65535")
        if not 0 <= self.dns_ttl <= 86400:
            raise ValueError("FORTKNOXX_OOB_DNS_TTL must be between 0 and 86400 seconds")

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
            dns_enabled=_flag(e, "FORTKNOXX_OOB_DNS_ENABLED"),
            dns_answer_ip=(e.get("FORTKNOXX_OOB_DNS_ANSWER_IP") or "").strip() or None,
            dns_port=_int(e, "FORTKNOXX_OOB_DNS_PORT", 10053),
            dns_ttl=_int(e, "FORTKNOXX_OOB_DNS_TTL", 60),
        )
        settings.validate()
        return settings
