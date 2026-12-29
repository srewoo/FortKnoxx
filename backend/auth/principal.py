"""Who is calling, what they may do, and which tenant and repositories they see."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass

from .models import UserRole

DEFAULT_TENANT = "default"

# Roles that see every repository of their tenant; the others need an explicit list.
TENANT_WIDE_ROLES = frozenset({UserRole.ADMIN, UserRole.SECURITY_LEAD})


@dataclass(frozen=True)
class Principal:
    """The authenticated caller. ``token_id`` is a non-reversible handle, safe to log.

    Defaults are the least-privileged combination: a read-only role that is
    assigned no repositories.
    """

    token_id: str
    kind: str = "api_token"  # api_token | service | mcp | env_token | user | disabled
    tenant_id: str = DEFAULT_TENANT
    role: UserRole = UserRole.AUDITOR
    repo_ids: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()  # empty = no extra restriction beyond the role
    user_id: str | None = None
    session_id: str | None = None  # set when the caller came with a session cookie
    mfa: bool = False  # the provider performed it, and we were told to require it

    @property
    def restricted(self) -> bool:
        return self.role not in TENANT_WIDE_ROLES

    def can_see_repo(self, repo_id: str) -> bool:
        return not self.restricted or repo_id in self.repo_ids


_current: ContextVar[Principal | None] = ContextVar("fortknoxx_principal", default=None)


def current_principal() -> Principal | None:
    return _current.get()


def set_current_principal(principal: Principal | None):
    """Bind the caller for this request and the background work it starts."""
    return _current.set(principal)


def reset_current_principal(token) -> None:
    _current.reset(token)


def tenant_key(key: str) -> str:
    """``key`` made unique per tenant, for documents whose ``_id`` is a content hash."""
    tenant = current_tenant()
    return key if tenant == DEFAULT_TENANT else f"{tenant}:{key}"


def current_tenant() -> str:
    """Tenant of the current request; ``default`` for startup and single-tenant jobs."""
    principal = _current.get()
    return principal.tenant_id if principal else DEFAULT_TENANT
