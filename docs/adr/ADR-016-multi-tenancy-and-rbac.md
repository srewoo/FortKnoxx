# ADR-016: Tenancy and access control enforced centrally

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** @sharaj
- **Tags:** security, data, api
- **Relates to:** ADR-008, ADR-015 (one datastore), docs/sie-gap-closure.md

## Context

Any valid API token was a full administrator of everything. There was a
second, unused JWT/RBAC stub (`auth/rbac.py`, `auth/jwt_handler.py`) that no
route called. Teams sharing one FortKnoxx could read each other's findings,
and an auditor's token could delete repositories.

## Constraints

- Existing single-tenant deployments must upgrade without configuration.
- About 100 routes and 25 collections: a rule every handler has to remember
  will be forgotten.
- Agent (MCP) tokens may never approve, accept risk or read secrets.

## Options considered

**A. A check in every handler.** Smallest mechanism; one omission is a leak.
**B. Central enforcement (chosen).** One route-policy table plus a database
handle that is already scoped.
**C. Postgres row-level security.** Strongest isolation, but needs the
Postgres migration ADR-015 proposes not to do.
**D. Do nothing.** One FortKnoxx per team.

## Decision

Option B, two independent layers:

1. **`auth/route_policy.py`** maps every route to one permission and the
   repository it concerns. A route without an entry is refused, and a test
   walks the real app to prove the table is complete.
2. **`db_client/tenant_scope.py`** is what `deps.get_db` returns: it adds the
   tenant (and, for restricted roles, the assigned repositories) to every
   filter and stamps every insert. It offers an explicit list of methods;
   `$lookup`, `$out` and raw commands raise.

Another tenant's object answers 404, never 403, so ids can't be probed.
Tokens are stored as SHA-256, shown once, and expire (90 days by default).

| Role | Repositories | May |
| --- | --- | --- |
| admin | all in tenant | everything, incl. tokens, secrets, settings |
| security_lead | all in tenant | scans, triage, risk acceptance, approvals |
| developer | assigned | scan, triage |
| auditor | assigned | read, export reports |

Environment tokens map to the `default` tenant as admin, except
`FORTKNOXX_PAT`, which is an agent token. They still need
`FORTKNOXX_APPROVER_TOKEN_IDS` to approve anything.

## Consequences

- The migration runs at every startup, is idempotent, and stamps existing
  documents with the `default` tenant (`python -m cli.migrate_tenancy` runs
  it by hand).
- **Behaviour change:** a deployment whose only token was `FORTKNOXX_PAT` now
  also gets a generated admin token file, because the PAT is no longer admin.
- Provider API keys are per tenant. Other tenants never fall back to the
  operator's environment keys.
- Routes authenticated differently (runners, health) use
  `deps.get_system_db` and must handle the tenant themselves.
- Isolation is application-level. Someone with direct database access sees
  every tenant.

## Reversibility

Two-way door: the extra `tenant_id` field is harmless to older code.

## Follow-ups

- [ ] Per-user sign-in (SSO); today identity is the token
- [ ] Tenant admin UI (API only: `/api/tenants`)
