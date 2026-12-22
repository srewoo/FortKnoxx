# ADR-015: One datastore (MongoDB) until Postgres has a real job

- **Status:** Proposed
- **Date:** 2026-12-22
- **Deciders:** @sharaj
- **Tags:** data, architecture, operations
- **Revises:** ADR-008 (data-store split), ADR-003 (Postgres vs MSSQL)

## Context

ADR-008 split the data: Postgres for identity, ownership and audit;
Mongo for scanner output. Seven months later:

- The only Postgres write path is `services/audit_writer.py`. The models
  for tenants, users and repositories (`db_client/models/`) and their one
  Alembic migration are never read or written by the app.
- `docker-compose.yml` doesn't run Postgres, and `POSTGRES_DSN` is unset
  by default.
- With `POSTGRES_DSN` unset, `record_audit()` threw the event away and
  logged it at debug level. All 28 call sites (repository deletes,
  approvals, identity changes, triage decisions) left no audit trail in
  a default deployment.
- The multi-tenancy plan (imppln Pillar A) puts `tenant_id` on Mongo
  collections and enforces it in the Mongo data layer, not in Postgres
  row-level security.

## Constraints

- Self-hosted, single-node deployments must keep working with one
  `docker compose up`.
- Audit events must survive in the default deployment.
- Don't break anyone who already set `POSTGRES_DSN`.

## Options considered

### Option A: Mongo only; audit log in an append-only Mongo collection

Write audit events to `audit_log` (indexed on `tenant_id, ts`). The app
has no update or delete path for it. Keep the Postgres code path working
while `POSTGRES_DSN` is set, and remove it once nobody uses it.
Cost: about 1 day; the fallback is done (below).

### Option B: Make Postgres mandatory and finish ADR-008

Add Postgres to compose, move identity and audit into it, and run
Alembic on startup. Cost: 3–6 eng-weeks (ADR-002's Phase 2 estimate),
plus a second database to back up, upgrade and monitor.

### Option C: Do nothing

Keep two stores. In practice that means default deployments have no
audit trail and carry an unused ORM layer.

## Trade-offs

| Dimension | A: Mongo only | B: Postgres mandatory | C: Do nothing |
| --- | --- | --- | --- |
| Audit trail by default | Yes | Yes | **No** |
| Ops burden | One DB | Two DBs, migrations | Two code paths |
| Tamper resistance | App-level append-only | RLS + DB grants | n/a |
| Tenancy enforcement | Data-layer filter (Pillar A) | RLS | n/a |
| Cost | ~1 day | 3–6 weeks | 0, but the audit gap stays |

Postgres row-level security is stronger isolation than a data-layer
filter. It's worth it once FortKnoxx runs as a hosted multi-tenant
service, which isn't the case today.

## Reversibility

Two-way door. Audit documents keep the same fields as the Postgres
`audit_log` table, so a later move to Postgres is a copy job, not a
redesign.

## Decision

**Proposed:** Option A. The Mongo audit fallback shipped on 2026-12-22
because the dropped-events bug was worth fixing whatever this ADR
decides. Removing `db_client/` waits until this ADR is accepted.

## Consequences

- Default deployments now keep an audit trail (`audit_log` collection).
- ADR-008's boundary rule no longer holds for audit while this is
  Proposed. If accepted, ADR-008 becomes "Superseded by ADR-015".
- Tamper resistance relies on the app having no write path besides
  insert. Pair this with a Mongo role that has only `insert` and `find`
  on `audit_log` in production.

## Follow-ups

- [x] `record_audit` writes to Mongo when Postgres is off (`tests/test_audit_writer.py`)
- [x] Index `audit_log (tenant_id, ts)` at startup
- [ ] Decide: accept, or choose B
- [ ] If accepted: delete `db_client/`, the SQLAlchemy/asyncpg/Alembic dependencies and the `POSTGRES_DSN` docs
- [ ] Add a read endpoint for auditors (paginated, admin-only)
