# ADR-011: Patent freedom-to-operate gate for F1, F3 and F6

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj (product owner); patent counsel (see Decision)
- **Tags:** legal, api-testing

## Context

Appendix B of `improvedVersion.md` lists third-party patents overlapping
F1 (traffic ingestion), F3 (context engine) and F6 (business-logic and
authorisation tests), and asked for patent counsel before they are built.
Task 2.0(c) made that sign-off a hard gate for Phase 3. Engineering cannot
assess patent risk.

## Constraints

- Engineering may not decide freedom-to-operate on its own.
- The design should keep the design-around levers Appendix B names even
  after sign-off, because they are also good engineering.

## Options considered

### Option A — Build after counsel sign-off, keeping the design-around levers (selected)

### Option B — Build behind a default-off feature flag pending counsel

### Option C — Do nothing: stop at Phase 2

## Trade-offs

Option A delivers the measured Tier B gap (access control) now. Option B
delays value with no technical benefit once sign-off exists. Option C
leaves the worst benchmark numbers untouched.

## Reversibility

One-way for the legal question, two-way for the code: every Phase 3
engine can be disabled per scan.

## Decision

On 2026-12-21 the product owner confirmed that patent counsel has signed
off on the F1/F3/F6 scope, and Phase 3 proceeds enabled. The counsel's
written opinion is not in this repository; **link it here** when filed.

Design-around levers kept regardless:

- **No production traffic interception.** Traffic comes only from explicit
  sources: specs, source code, HAR/Postman import, a test-environment
  listen proxy (task 4.9). eBPF, mirroring and gateway connectors stay
  deferred (Phase 5).
- **Deterministic oracles.** Findings are confirmed by read-back as the
  owner, seeded canaries, or out-of-band callbacks, with a negative
  control; not by a learned model of "normal" traffic.
- **Ownership facts from explicit evidence** (create/list responses, `/me`,
  JWT `sub`), each stored with its basis and confidence.

## Consequences

- Phase 3 tasks 3.1–3.7 are unblocked.
- Any later move toward live-traffic capture needs a new review.

## Follow-ups

- [ ] Link counsel's written opinion.
- [ ] Re-review before building Phase 5 traffic capture.
