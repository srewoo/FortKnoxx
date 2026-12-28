# ADR-024: Declared expected access for live access tests

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, frontend, security, testing

## Context

The access tests prove "user B received user A's data". They cannot prove
"B should not have". Without that premise a shared forum post is reported as
a broken access control, an administrator's legitimate read is a finding, and
a restricted function with an ordinary name is never tried. The premise today
is inferred from responses (listing differences, owner fields), and nobody can
see or correct it.

Separately, the code scan already stores which route handlers have no guard
(`api_code_routes.guards`), and a live scan never used that.

## Constraints

- A declaration must never turn a failed attack into a finding, and never
  upgrade a result.
- It can hide findings, so the person being checked must not be able to
  loosen it alone (ADR-020's rule for "the same person").
- With no declaration, and with the feature off, a scan must send the same
  requests and report the same findings as before.
- The scanned repository must not be able to apply a declaration by itself.
- No new dependency; no policy language.

## Options considered

### Option A: a small declaration stored by FortKnoxx (chosen)

Roles with inheritance, six audiences per method and path (`public`,
`signed_in`, `tenant`, `owner`, `roles`, `unspecified`), per-role overrides
and one "shared when a field equals a value" condition. One editable draft
per repository; activated versions are immutable and numbered; the repository
points at the active one, so there is never a moment with half a declaration.

- Pros: deterministic, small enough to review, same model for UI and tests.
- Cons: cannot express header- or subdomain-selected tenancy, GraphQL fields
  or richer conditions.

### Option B: a policy engine (OPA/Rego, Casbin)

- Pros: expressive.
- Cons: a language to learn for a table with six audiences; a new dependency.

### Option C: natural-language rules read by a model

- Cons: verdicts must be deterministic (ADR-018).

### Option D: do nothing

- Cons: the false positives and the blind spots above stay, and "inferred"
  stays invisible.

## Decision

Option A, behind `FORTKNOXX_EXPERIMENTAL=access_policy` (default off).

- **Where it lives.** The active version in the database is the only thing a
  scan reads. A scan may propose a draft; the repository file
  (`.fortknoxx/access.yml`) is a later increment and will also only propose.
- **Who may change it.** Saving a draft needs `repo:update`. Activating needs
  `approval:create` and the existing approver check. If the draft lets anyone
  in who was refused or undecided before, the approver must not be any editor
  of that draft. Agent tokens are refused.
- **What it does to a result.** Only the access tests FK-BL001, 002, 003,
  005, 006, 008, 010, 011, 015 and 016 are judged. Every other finding passes
  through untouched. An access the declaration allows is listed as "as
  declared" and not reported, unless the response held a credential field. A
  refusal counts only when every attack was answered 401, 403 or 404; a 200
  without a signal is "could not be decided". Rules that refuse someone and
  were reached by no test are listed as "not tested".
- **No declaration.** Results are still recorded (all "no rule"), so a draft
  can be built from them, and every summary says verdicts are inferred.
- **Draft from a scan.** Only refusals that were really seen are pre-filled
  (`owner`). Anything that would accept an observed access is a suggestion one
  person has to click, one at a time.
- **Test users.** A saved test user gets a free role name and an optional
  application tenant (`app_tenant`, never FortKnoxx's own `tenant_id`). The
  two users compared with each other are the first two with the same role and
  tenant.
- **Route leads.** With the feature on, every stored code route without a
  guard is a lead. Tests the 400-test cap dropped are run after all when they
  try a lead (up to 100), and each lead ends with what the live tests saw, or
  "could not be tested". A lead is never a finding by itself.
- **A broken pointer** (missing or invalid version) fails the access tests
  with that reason. It never falls back to "no declaration".

## Consequences

- Positive: intended sharing and administrators' reads stop being findings
  once declared; unexpected refusals and untested rules become visible.
- Negative: a wrong declaration hides real flaws. Mitigated by the second
  person for any loosening, the audit record, and listing every suppressed
  result with its rule.
- Not built in this increment:
  - the planning-time privacy premise (`declared_private`), so a declaration
    cannot yet make a capped "likely" read "confirmed";
  - tenant isolation tests (a second tenant's user as an actor), extra role
    actors, and function-level candidates taken from `roles` rules;
  - judging canary hits (FK-BL012) and agent runs;
  - the repository file, the benchmark `--policy` option.
- Every result therefore states "tenant isolation: not tested".

## Reversibility

Two-way door. Switching the flag off restores today's behaviour; stored
versions are ignored and the summary says so. Collections added:
`access_policies`, `access_policy_drafts`, `access_results` (all deleted with
their repository).

## Follow-ups

- [ ] `declared_private` at planning, with the ownership-basis guard.
- [ ] Tenant actor and cross-tenant tests; role actors for function-level tests.
- [ ] Benchmark runs with and without a declaration, published separately.
- [ ] Decide whether a one-person team may activate a loosening (owner).
