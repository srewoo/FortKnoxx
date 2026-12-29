"""Role -> permission matrix, and the hard limits on agent (MCP) tokens."""

from __future__ import annotations

from .models import UserRole
from .principal import Principal

A, L, D, V = UserRole.ADMIN, UserRole.SECURITY_LEAD, UserRole.DEVELOPER, UserRole.AUDITOR

PERMISSIONS: dict[str, frozenset[UserRole]] = {
    # Tenants and tokens
    "tenant:manage": frozenset({A}),  # additionally limited to the default tenant (see route_policy)
    "token:manage": frozenset({A}),
    "user:create": frozenset({A}),
    "user:update": frozenset({A}),
    "user:delete": frozenset({A}),
    "user:list": frozenset({A, L}),
    # A signed-in user's own API tokens (the route also requires a session).
    "token:self": frozenset({A, L, D, V}),
    # Sign-ins carry names and addresses.
    "audit:view": frozenset({A, L}),
    # Repositories. Creating one is tenant-wide: a restricted role could not see the result.
    "repo:create": frozenset({A, L}),
    "repo:update": frozenset({A, L, D}),
    "repo:delete": frozenset({A, L}),
    "repo:view": frozenset({A, L, D, V}),
    # Scans
    "scan:start": frozenset({A, L, D}),
    "scan:stop": frozenset({A, L, D}),
    "scan:view": frozenset({A, L, D, V}),
    "scan:delete": frozenset({A, L}),
    "dast:run_prod": frozenset({A, L}),
    # Lets a repository's scans reach addresses inside the operator's own network.
    "dast:allow_private": frozenset({A, L}),
    # An agent-driven live run: started by a person, never by an agent token.
    "pentest:run": frozenset({A, L}),
    # Findings
    "vuln:view": frozenset({A, L, D, V}),
    "vuln:update": frozenset({A, L, D}),
    "vuln:delete": frozenset({A, L}),
    "risk:accept": frozenset({A, L}),
    # Take a finding out of the release gate, alone or by approving someone's request.
    "vuln:dismiss_blocking": frozenset({A, L}),
    # Writes to the customer's repository (ADR-034): switching it on, and each pull request.
    "fix:configure": frozenset({A, L}),
    "fix:open_pr": frozenset({A, L}),
    # Sends a finding to an issue tracker (ADR-031)
    "ticket:write": frozenset({A, L, D}),
    # Reports
    "report:view": frozenset({A, L, D, V}),
    "report:export": frozenset({A, L, V}),
    "report:generate": frozenset({A, L, V}),
    # Signs or withdraws a test report (ADR-028): a person vouching for what it says.
    "report:sign": frozenset({A, L}),
    # Approvals (separation of duties)
    "approval:view": frozenset({A, L, D, V}),
    "approval:create": frozenset({A, L}),
    "approval:revoke": frozenset({A, L}),
    # Configuration and secrets
    "settings:view": frozenset({A, L}),
    "settings:update": frozenset({A}),
    "secrets:view": frozenset({A}),
    "secrets:update": frozenset({A}),
    "identity:manage": frozenset({A, L}),
    "runner:manage": frozenset({A, L}),
    "webhook:manage": frozenset({A, L}),
    # Anyone signed in: own identity, static reference data
    "self:view": frozenset({A, L, D, V}),
}

# An agent token may never do these, whatever role it was given: people approve,
# accept risk and hold secrets (docs/sie-gap-closure.md).
MCP_DENIED_PREFIXES = (
    "approval:create",
    "approval:revoke",
    "risk:accept",
    "vuln:dismiss_blocking",
    "report:sign",
    "fix:",
    "token:",
    "tenant:",
    "secrets:",
    "settings:update",
    "user:",
    "audit:",
    "identity:",
    "dast:run_prod",
    "dast:allow_private",
    "pentest:",
    # Both send findings, or signed scan results, out of the product.
    "ticket:",
    "webhook:",
)

# People approve, and write to a customer's repository, in a session, never through a token that acts for them.
# Nor may such a token hand out access: what it granted would outlive its owner's.
SESSION_ONLY = frozenset({
    "approval:create", "approval:revoke", "fix:open_pr", "token:manage", "user:update", "user:delete",
})  # fmt: skip

# A token's optional ``scopes`` narrow its role further.
SCOPES: dict[str, frozenset[str]] = {
    "read": frozenset(p for p in PERMISSIONS if p.endswith(":view") or p == "user:list"),
    "scan": frozenset({"scan:start", "scan:stop"}),
    "triage": frozenset({"vuln:update", "risk:accept"}),
    "report": frozenset({"report:generate", "report:export"}),
}


def role_has(role: UserRole, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, frozenset())


def role_covers(owner: UserRole, role: UserRole) -> bool:
    """Every permission of ``role`` is one of ``owner``'s. A rank comparison is not enough:
    an auditor may export reports and a developer may not."""
    return all(role_has(owner, p) for p in PERMISSIONS if role_has(role, p))


def allowed(principal: Principal, permission: str) -> bool:
    """Default deny: unknown permission, wrong role, agent limits, or outside the token's scopes."""
    if not role_has(principal.role, permission):
        return False
    if principal.kind == "mcp" and permission.startswith(MCP_DENIED_PREFIXES):
        return False
    if principal.user_id and principal.kind != "user" and permission in SESSION_ONLY:
        return False
    if principal.scopes and permission != "self:view":
        return any(permission in SCOPES.get(s, frozenset()) for s in principal.scopes)
    return True


def permissions_of(principal: Principal) -> list[str]:
    return sorted(p for p in PERMISSIONS if allowed(principal, p))
