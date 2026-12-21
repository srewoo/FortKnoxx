# ADR-009: Use the repository as the "Application" for live API testing

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj
- **Tags:** backend, data, api-testing

## Context

The improved-version PRD (`improvedVersion.md`, F2, F16) speaks of an
*Application*: one tested product with its spec, code, identities, routes,
coverage and access matrix. FortKnoxx has no such entity. Its unit of work
is the **repository** (`db.repositories`), which already carries the
registered DAST target (`target_url`, `allow_private_dast`), the OpenAPI
URL, scans, findings, approvals and the release gate. Phase 2 (identities,
coverage ledger v2, API catalogue) needs a key to hang new data on now.

## Constraints

- No migration of existing scans, findings or approvals.
- Every new collection must be scoped to one owner key so per-object
  authorisation and deletion cascade stay simple.
- Must not block a later multi-repo application (monorepo with several
  deployable services, or one service built from several repos).

## Options considered

### Option A — Repository is the application (selected)

New collections (`api_identities`, `coverage_routes`, `access_matrix`,
`api_catalog`) are keyed by `repo_id`.
**Pros:** zero migration; reuses repo-level target guard, approvals and
gate. **Cons:** one repo with several deployables gets one shared
identity set and catalogue. **Cost:** none.

### Option B — New `applications` entity now

`applications {id, name, repo_ids[], targets[]}` and re-key all new data.
**Pros:** models monorepos and multi-repo apps correctly. **Cons:** new
CRUD, UI, migration of target/approval scoping, and every route needs a
second ownership check. **Cost:** ~2 eng-weeks before any testing value.

### Option C — Do nothing

Keep identities in per-scan request bodies (`auth_config`,
`secondary_auth_config`) as today. **Cons:** credentials re-sent on every
scan, no cross-scan coverage or access-matrix baseline: Phase 3 is not
possible.

## Trade-offs

| Dimension     | A: repo | B: application | C: nothing |
| ------------- | ------- | -------------- | ---------- |
| Migration     | none    | moderate       | none       |
| Monorepo fit  | weak    | good           | n/a        |
| Unblocks P2/3 | yes     | yes, later     | no         |

## Reversibility

Two-way door. All new data carries `repo_id`; introducing `applications`
later is an additive mapping `application_id → [repo_id]` plus a backfill.

## Decision

Key every Phase 2–4 artefact by `repo_id`; revisit when a customer needs
one identity set across several repositories.

## Consequences

- API routes are nested under `/repositories/{repo_id}/…` and reuse the
  repository existence check.
- Deleting a repository must cascade to the new collections.

## Follow-ups

- [x] Identities, coverage ledger v2, catalogue keyed by `repo_id`.
- [ ] Revisit if multi-repo applications are requested.
