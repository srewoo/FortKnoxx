# ADR-014: Product focus and feature tiers

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj
- **Tags:** scope, product

## Context

FortKnoxx wraps 40+ scanners and kept adding surfaces: OAuth, GraphQL and
LLM API checks, an OOB callback server, a recording proxy, CNAPP scanners
and LLM red-teaming. Most had no benchmark or contract test, and several
were on by default. A review rated scope control 5/10: a reader cannot tell
what the product stands behind.

## Decision

**Focus.** FortKnoxx is (1) SAST with dataflow verification, (2) supply-chain
and CI/CD scanning, (3) proven API authorisation testing (BOLA/BFLA with
oracles), behind (4) a human-gated MCP boundary. Everything else is a
supporting feature or an experiment.

**Tiers** (`backend/engines/feature_tiers.py`):

| Tier | Default | Requirement |
|---|---|---|
| core | on | cites evidence: a published benchmark or a test file of real behaviour |
| supported | on or off | maintained; if on by default without evidence it must sit in `PENDING_CONTRACT` |
| experimental | off | no support promise; scanner flags default `False`, other features need `FORTKNOXX_EXPERIMENTAL=<name>` |

**Experimental today:** LLM security scanner, garak, promptfoo, Prowler,
kube-bench, kube-hunter, Kubescape, the recording proxy, the OOB server and
the OAuth / GraphQL / LLM API check modules (which no scan path calls yet).

**Changes in this ADR:** `enable_llm_security_scanner` now defaults to
`False`; `POST /repositories/{id}/proxy/start|stop` return 404 unless
`FORTKNOXX_EXPERIMENTAL` includes `recording_proxy`. HAR/Postman imports
stay available.

**Enforcement.** `tests/test_feature_tiers.py` fails if a `ScannerSettings`
flag is unclassified, an experimental scanner defaults on, a core feature's
evidence file or benchmark is missing, or a default-on supported scanner
without evidence is not in `PENDING_CONTRACT`.

## Options considered

- **Tiers with enforcement (selected).**
- **Delete everything outside the focus.** Loses working code some users rely
  on; tiers get most of the benefit reversibly.
- **Do nothing.** Keeps the scope problem.

## Reversibility

Two-way door: a tier is one line in `feature_tiers.py`; defaults are settings.

## Consequences

- `PENDING_CONTRACT` (30 default-on scanners) is the backlog for wrapper
  contract tests. A scanner leaves it by gaining a contract test (and moving
  to core) or by defaulting off.
- Promoting an experiment needs evidence, the same bar as core.
