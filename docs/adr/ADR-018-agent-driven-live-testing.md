# ADR-018: Agent-driven live testing

- Status: Proposed
- Date: 2026-12-23

## Context

Live testing in FortKnoxx is a fixed sequence. The access-control suite builds
a grid from the route inventory and what it can infer about ownership, and the
proof protocol decides each test. It finds what its heuristics think of. On the
held-out benchmark the checks that need knowledge of the business (which route
is privileged, whose object this is) score lowest.

Tools such as ARTEX let a language model hold the loop: it plans, runs commands
in a sandbox and reports findings, with the proof standard written mostly into
prompts. ARTEX is AGPL-3.0, so none of its code can be used here.

Three earlier decisions constrain any answer:

- ADR-014: the product is dataflow SAST, supply chain and CI checks, and proven
  API authorisation. A new capability starts as experimental.
- ADR-011: findings come from deterministic oracles with a negative control.
- ADR-012: only the scanner broker holds the Docker socket.

## Options

1. **Do nothing.** The grid stays the only source of live tests.
2. **An agent with a shell in a sandbox** (the ARTEX design). The widest reach.
   It needs a per-run container, an egress proxy and command approval, all new
   infrastructure, and the proof standard would rest on what the model writes.
3. **The model proposes, the proof protocol decides.** The model's tools are
   FortKnoxx services. It picks a hypothesis from a fixed catalogue; code builds
   the existing `ProofTest` and `run_proof` decides it.

## Decision

Option 3, as the experimental feature `agent_pentest`
(`FORTKNOXX_EXPERIMENTAL=agent_pentest`). Code: `backend/llm/tool_loop/`,
`backend/engines/agent_pentest/`, `backend/services/pentest_run.py`,
`backend/api/routes/pentest.py`. How it works: `docs/agent-pentest.md`.

What is enforced in code, whatever the prompt or the model says:

- The model sends no request of its own making. Its one free choice of request
  is a GET of a plain in-scope path, to look at a page. Every other request is
  built by an existing check.
- Only `run_proof` can confirm a finding. A second model pass can lower a
  confirmed finding to "needs review"; nothing can raise one.
- Scope (path prefixes, read-only or not) is checked on every tool call. Checks
  that change data never run on production.
- Each run has a cap on turns, tokens and cost, and on tests and observations.
  The scan's cancel and deadline stop it.
- The model sees the structure of responses, not their contents.
- A run is complete only when every check the route inventory calls for was
  decided. A waived or undecided check makes the run partial, and waivers are
  bounded, so the model cannot waive its way to a clean report. The stored
  coverage statement is computed from the run, not written by the model.
- To start: a registered target, proof of control over it (a published file)
  unless it resolves only to private addresses, two test users, and on
  production an approval for `pentest` that is used up by the run. Agent (MCP)
  tokens cannot start a run.

## Consequences

- Reach is limited to the catalogue: object read, function access, cross-user
  write and delete, profile write, mass assignment, value tampering. Injection,
  SSRF and multi-step chains that need custom requests are out of reach until a
  check exists for them. That is the price of keeping the oracle deterministic.
- No sandbox, proxy or new container profile is needed, and ADR-012 is untouched.
- The first FortKnoxx feature where a model's choice causes live traffic. It
  stays experimental until `benchmarks/dast/` shows it finds flaws the fixed
  grid misses without adding false confirmed findings. That measurement has not
  been made.
- Structural summaries of the target's responses, route names and object ids go
  to the configured model provider. Operators must be allowed to send those.
- Model spend is a new per-scan cost, capped per run (default 2 USD).

## Reversibility

Two-way door. The feature is off by default and adds no data other scans read.
Removing it means deleting the packages above and the three routes.
