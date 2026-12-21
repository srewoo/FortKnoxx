# ADR-010: Storage of test-identity credentials

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj
- **Tags:** security, data-at-rest, api-testing

## Context

Task 2.1 (identity manager, PRD F5) stores credentials for test users of
the *target* application: passwords, API keys, OAuth client secrets,
cookies. The PRD named a `secrets_vault` that it believed did not exist.
It does exist: `backend/secrets_vault/` provides a Fernet
`EncryptionService` keyed by `ENCRYPTION_MASTER_KEY`, plus a `SecretsVault`
model with RBAC fields. ADR-006 decided per-tenant envelope encryption
(Vault Transit KEKs wrapping AES-256-GCM DEKs) but is not implemented yet.

While reviewing it we found that `EncryptionService` generated a random
key when `ENCRYPTION_MASTER_KEY` was unset and **logged that key in plain
text**. Data encrypted that way was unreadable after a restart and the key
sat in the logs.

## Constraints

- Secrets encrypted at rest, never returned by the API, never logged,
  never placed in prompts or evidence (`eyJ…<last4>` masking only).
- Must work in today's single-tenant, Mongo-only deployments.
- Must be replaceable by the ADR-006 envelope without touching callers.

## Options considered

### Option A — Existing Fernet `EncryptionService` behind a small cipher interface (selected)

`engines/api_testing/credential_store.py` encrypts only the secret fields
of an identity recipe with the existing service, and refuses to store
anything when `ENCRYPTION_MASTER_KEY` is not configured.
**Pros:** available now; one key already managed by operators.
**Cons:** single key, no per-tenant erasure until ADR-006 lands.

### Option B — Implement the ADR-006 envelope first

**Pros:** BYOK and crypto-erasure from day one. **Cons:** needs a running
Vault/KMS and the abstraction layer; blocks Phase 2 by weeks.

### Option C — Do nothing (credentials per scan request)

**Cons:** credentials travel with every request and land in scan
documents; no token refresh across a long scan.

## Trade-offs

| Dimension       | A: Fernet + interface | B: envelope first | C: nothing |
| --------------- | --------------------- | ----------------- | ---------- |
| Time to value   | now                   | weeks             | now        |
| Per-tenant BYOK | later (ADR-006)       | yes               | no         |
| Plaintext risk  | low                   | lowest            | high       |

## Reversibility

Two-way door. Ciphertexts carry a scheme prefix (`fernet:v1:`); an
envelope implementation can decrypt old values and re-wrap lazily.

## Decision

Use the existing Fernet `EncryptionService` through a `CredentialCipher`
interface, require a configured master key, and fix the key-logging bug.

## Consequences

- Identity creation fails with a clear 503 when no master key is set.
- `EncryptionService` no longer logs generated keys.
- ADR-006 implementation must provide a `CredentialCipher`.

## Follow-ups

- [x] `credential_store.py` with scheme-prefixed ciphertexts.
- [x] Stop logging generated master keys.
- [ ] Provide an ADR-006 envelope `CredentialCipher`.
