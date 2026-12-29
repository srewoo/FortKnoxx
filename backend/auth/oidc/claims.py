"""ID token claims to a role and tenant, or a refusal. No I/O."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..models import UserRole
from ..principal import DEFAULT_TENANT
from .config import OidcSettings

# Highest first. developer does not include auditor's report:export.
_RANK = (UserRole.ADMIN, UserRole.SECURITY_LEAD, UserRole.DEVELOPER, UserRole.AUDITOR)


class Refused(Exception):
    """A sign-in that must not happen. ``code`` is fixed and safe to show and log."""

    def __init__(self, code: str, *, subject: str | None = None, tenant_id: str | None = None) -> None:
        super().__init__(code)
        self.code, self.subject, self.tenant_id = code, subject, tenant_id


@dataclass(frozen=True)
class Decision:
    role: UserRole | None  # None: known to the provider, given no access here
    tenant_id: str
    role_source: str  # idp | manual | bootstrap
    mfa_verified: bool


def _check_mfa(claims: Mapping[str, Any], settings: OidcSettings) -> bool:
    """acr_values is only a request, so the claim that comes back is what counts."""
    if settings.mfa == "off":
        return False
    if settings.mfa == "amr":
        amr = claims.get("amr")
        passed = isinstance(amr, list) and bool(settings.mfa_amr & {a for a in amr if isinstance(a, str)})
    else:
        passed = claims.get("acr") in settings.acr_values
    if not passed:
        raise Refused("mfa_required", subject=claims.get("sub"))
    return True


def _is_bootstrap(claims: Mapping[str, Any], settings: OidcSettings) -> bool:
    if f"sub:{claims['sub']}" in settings.bootstrap:
        return True
    email = claims.get("email")
    return (
        claims.get("email_verified") is True
        and isinstance(email, str)
        and f"email:{email.lower()}" in settings.bootstrap
    )


def _role_values(claims: Mapping[str, Any], path: str) -> set[str]:
    names = claims.get("_claim_names")
    # Entra moves a long group list behind a link; reading "no groups" would be wrong.
    if isinstance(names, Mapping) and (path in names or path.split(".")[0] in names):
        raise Refused("group_overage", subject=claims.get("sub"))
    value: Any = claims.get(path)  # namespaced claims have dots in their own name
    if value is None:
        value = claims
        for part in path.split("."):
            value = value.get(part) if isinstance(value, Mapping) else None
    if isinstance(value, str):
        return {value}
    return {v for v in value if isinstance(v, str)} if isinstance(value, list) else set()


def decide(claims: Mapping[str, Any], settings: OidcSettings, existing: Mapping[str, Any] | None) -> Decision:
    """``claims`` are already verified; ``existing`` is the user's row, if there is one."""
    verified = _check_mfa(claims, settings)
    if _is_bootstrap(claims, settings):
        return Decision(UserRole.ADMIN, DEFAULT_TENANT, "bootstrap", verified)
    old = existing or {}
    tenant = old.get("tenant_id", DEFAULT_TENANT)
    if not settings.role_map:
        role = UserRole(old["role"]) if old.get("role") else None
        return Decision(role, tenant, old.get("role_source", "manual"), verified)
    values = _role_values(claims, settings.role_claim)
    matches = [rule for rule in settings.role_map if rule.value in values]
    tenants = {rule.tenant for rule in matches}
    if len(tenants) > 1:
        raise Refused("multiple_tenants", subject=claims["sub"])
    if not matches:
        return Decision(None, tenant, "idp", verified)
    role = min((rule.role for rule in matches), key=_RANK.index)
    return Decision(role, tenants.pop(), "idp", verified)
