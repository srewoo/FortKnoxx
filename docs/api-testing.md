# Live API testing (`backend/engines/api_testing/`)

How FortKnoxx tests a running API for access-control and logic flaws.
Design background: `improvedVersion.md` Part II, ADR-009 to ADR-011.

## Rules every live test follows

1. **All traffic goes through the guarded client.** Build it with
   `engines.api_testing.http.build_client(EgressPolicy(...))`, or reuse the
   client a scan passes in. It enforces the host allowlist, DNS pinning,
   the rate limit, 5xx back-off and a kill switch, and adds
   `X-FortKnoxx-Scan: <scan_id>` to every request. Never create a bare
   `httpx.AsyncClient` in a test.
2. **Every finding comes from the proof protocol** (`proof.py`). Each test
   is a `ProofTest` with these parts, run by `run_proof`:
   - `baseline`: the legitimate request must succeed, otherwise the test
     is skipped.
   - `control`: the nearest legitimate request, checked with the same
     oracle. If the oracle passes here, the test is rejected as
     `invalid_oracle`.
   - `attack`: repeated `repeats` times.
   - `cleanup`: always runs.

   Only `confirmed` findings reach the main list; `likely` and
   `informational` go to "needs review".
3. **Oracles are deterministic:** marker, read-back as the owner,
   out-of-band callback (`oob.py`), timing (at least 3× the baseline p95,
   twice), or a content signature. `is_real_success()` treats a 200 with an
   error body as a failure. An LLM may propose, but never decides.
4. **Identities:** `identities.py`.
   - `IdentitySession(identity, client).send(Exchange)` sends a request as
     one test user. It logs in lazily from a recipe (`recipes.py`) or uses
     static material, and refreshes on JWT `exp` or on a 401 that follows
     an earlier success.
   - `swap(exchange, to)` and `anonymous(exchange)` replace or strip all
     auth material.
   - `identity_from_auth_config(name, cfg)` adapts the per-scan
     `auth_config` dicts.
5. **Evidence:** `actions.act(label, session, method, url, json)` sends a
   request and returns `(response, Step)`. Steps are masked, so tokens
   appear as `eyJ…last4`. `evidence.build_evidence(steps)` produces the
   request chain, the control-vs-attack diff and a cURL reproduction that
   uses `$TOKEN_<IDENTITY>` placeholders.
6. **Coverage:** wrap test traffic in
   `ledger.attack_context("<attack_class>")` (or `await
   ledger.tagged(cls, coro)`). The guarded transport then records method,
   route template, attack class and identity for every request it actually
   sends (`ATTACK_CLASSES` lists the classes).
7. **Safety:**
   - Write, burst or race tests against a `production` target need an
     approval from `services/approvals.py`.
   - Edits must reverse themselves, and created objects are tracked and
     deleted (see `proofs_write._Tracker`).
   - Never delete data the test did not create.
   - Credentials never appear in logs, prompts or evidence.
8. **Stable test IDs** go in `test_id` and `rule_id`, for example:
   - `FK-BL001`: access control (BOLA).
   - `FK-AB001`: auth bypass.
   - `FK-MA001`: mass assignment.
   - `FK-SDE001`: sensitive data exposure.
   - `FK-LLM001`: LLM tests.
   - `FK-OAUTH001`: OAuth tests.
   - `FK-GQL001`: GraphQL tests.

## Modules

| Module | Purpose |
| --- | --- |
| `egress.py`, `http.py` | Egress policy and guarded transport (task 2.6) |
| `credential_store.py`, `recipes.py`, `identities.py`, `identity_store.py` | Test identities (task 2.1, ADR-010) |
| `proof.py`, `evidence.py`, `actions.py` | Proof protocol (task 2.2) |
| `proofs_read.py`, `proofs_write.py`, `probe_confirm.py` | Read/write access proofs; re-confirmation of probe findings |
| `ledger.py` | Request ledger (task 2.3); persisted by `services/coverage_ledger.py` |
| `routes/` | Route extraction from source code (task 2.4) |
| `oob.py` | Out-of-band callback client (task 4.4; server in `apps/oob-server/`) |
| `injection_runner.py`, `checks/injection_*.py`, `ssrf_checks.py`, `xxe_checks.py`, `ssti_checks.py`, `path_traversal.py`, `open_redirect.py`, `reflected_xss.py` | Injection proofs FK-INJ001 to FK-INJ070 (ADR-026, experimental `injection_proofs`): a scan asks with `enable_injection_proofs`, needs the profile `active`, and on production an approval naming `dast_active` |
| `scan_support.py` | Per-scan client, ledger lifecycle, Schemathesis identities |

## Testing a test

- Use `httpx.MockTransport` with a small stateful fake app; see
  `backend/tests/api_testing/fake_app.py`.
- Every test needs a vulnerable and a safe fixture: confirmed on the
  vulnerable one, never confirmed on the safe one.
- Run with `cd backend && venv/bin/python -m pytest -q tests/api_testing`.
