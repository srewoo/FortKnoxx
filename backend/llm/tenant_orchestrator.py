"""One LLM orchestrator per tenant, behind the interface of a single one.

An orchestrator holds API keys and clients on itself. Sharing one instance
between tenants would let the second tenant spend, and send its code to, the
first tenant's provider account.
"""

from __future__ import annotations

from typing import Any

from auth.principal import current_tenant


class TenantOrchestrator:
    """Delegates every attribute to the current tenant's ``LLMOrchestrator``."""

    def __init__(self, db: Any = None, settings_manager: Any = None) -> None:
        self._db, self._settings_manager = db, settings_manager
        self._by_tenant: dict[str, Any] = {}

    def for_tenant(self, tenant_id: str) -> Any:
        if tenant_id not in self._by_tenant:
            from llm.orchestrator import LLMOrchestrator

            self._by_tenant[tenant_id] = LLMOrchestrator(db=self._db, settings_manager=self._settings_manager)
        return self._by_tenant[tenant_id]

    def forget(self, tenant_id: str) -> None:
        """Drop cached keys and clients (the tenant changed its API keys)."""
        self._by_tenant.pop(tenant_id, None)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.for_tenant(current_tenant()), name)
