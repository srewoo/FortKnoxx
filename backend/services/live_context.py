"""What the stages of one live scan work from."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing.ledger import RequestLedger

logger = logging.getLogger(__name__)


@dataclass
class LiveContext:
    db: Any
    scan_id: str
    repo_id: str
    target_url: str
    scan_type: str = "dast"
    profile: str = "safe"
    templates: list[str] | None = None
    openapi_url: str | None = None
    auth_config: dict[str, Any] | None = None
    secondary_auth_config: dict[str, Any] | None = None
    admin_auth_config: dict[str, Any] | None = None
    probe_paths: list[str] | None = None
    max_crawl_pages: int = 100
    enable_zap: bool = False
    enable_schemathesis: bool = False
    enable_nuclei: bool = False
    enable_dom_xss: bool = False
    enable_nosql: bool = False
    enable_jwt_tampering: bool = False
    enable_write_access: bool = False
    enable_access_suite: bool = False
    enable_browser_crawl: bool = False  # ADR-025
    enable_client_xss: bool = False  # ADR-025
    client_routes: list[Any] = field(default_factory=list)  # pages with parameters, from the crawl
    injection_classes: Sequence[str] | None = None  # ADR-026: which injection proofs were asked for
    repo_path: str | None = None
    zap_scanner: Any = None
    schemathesis_scanner: Any = None
    allow_private: bool = False
    http_client: httpx.AsyncClient | None = None
    request_ledger: RequestLedger = field(default_factory=RequestLedger)
    # Set by ``live_policy.production_read_only``.
    production_steps: Sequence[str] = ()
    skipped_runs: Sequence[dict[str, Any]] = ()
    # Filled in as the scan goes.
    auth_headers: dict[str, str] = field(default_factory=dict)
    nuclei_templates: list[str] | None = None
    discovery: dict[str, Any] | None = None
    crawled: list[dict[str, Any]] = field(default_factory=list)
    harvested: list[str] = field(default_factory=list)
    logins: Any = None  # services.scan_logins.ScanLogins, once the saved test users were checked
    # ADR-026: callback addresses for blind flaws. Contacts nothing until a check asks.
    callbacks: Any = None

    def __post_init__(self) -> None:
        if self.callbacks is None:
            from engines.api_testing.oob_oracle import OOBSession

            self.callbacks = OOBSession(self.scan_id)

    async def end_callbacks(self) -> None:
        """Ends the listener session and records on the scan what the callbacks were used for."""
        try:
            await self.callbacks.close()
            if (summary := self.callbacks.summary()) is not None:
                await self.db.scans.update_one({"id": self.scan_id}, {"$set": {"callbacks": summary}})
        except Exception as exc:  # noqa: BLE001 - the scan's own ending is already written
            logger.warning(
                "callback session of scan %s not ended cleanly: %s", self.scan_id, type(exc).__name__
            )

    def acting_as(self, part: str) -> dict[str, Any] | None:
        """The login to act with: none for a saved user whose login was not verified."""
        if self.logins is not None:
            return getattr(self.logins, part)
        return self.auth_config if part == "primary" else self.secondary_auth_config

    def unverified(self, *parts: str) -> bool:
        return self.logins is not None and any(part in self.logins.problems for part in parts)

    @property
    def fresh_headers(self) -> dict[str, str] | None:
        """Read at the moment of use: with one session per user, each login ends the one before."""
        from services.dast_discovery import _build_auth_headers

        return _build_auth_headers(self.acting_as("primary")) or None

    @property
    def zap_enabled(self) -> bool:
        return self.enable_zap or self.zap_scanner is not None

    @property
    def spec_target(self) -> str | None:
        found = (self.discovery or {}).get("openapi_urls") or []
        return self.openapi_url or (found[0] if found else None)

    @property
    def get_urls(self) -> list[str]:
        """Concrete GET URLs (harvested ``{id}`` -> 1) for the probes."""
        return [t.replace("{id}", "1") for t in self.harvested]

    @property
    def form_urls(self) -> list[str]:
        """Parameterised GET forms found while crawling (search and filter sinks)."""
        return list(dict.fromkeys(u for page in self.crawled for u in page.get("get_form_urls") or []))
