# ADR-027: Requests composed by the agent pass a gate; proofs decide

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, security, llm, testing

## Context

ADR-018 gave the agent a fixed catalogue: open a path with GET, and ask for one
of seven access checks. It cannot set a query, so it cannot reach most inputs,
and it has no way to get an injection hypothesis tested. Letting a model send
requests of its own reverses ADR-018's rule "the model sends no request of its
own", so it needs its own decision.

A model can be steered by what it reads: a response of the tested application
may contain instructions. The design therefore assumes a fully steered model
and asks what it could still do.

## Options

1. **Do nothing.** The agent stays an orderer of access checks.
2. **A raw HTTP tool.** Reaches everything; nothing can be checked field by
   field, and the model types hosts.
3. **Structured request fields through a gate, verdicts only from proofs**
   (chosen).
4. **Model-written payloads.** The model could pick a "true" and a "false"
   input that differ for innocent reasons; rejected.

## Decision

- **`send_request`** takes method, a route with `{name}` placeholders, their
  values, query pairs, a few headers and an identity. The model never types a
  host. It gets the response's structure and signals computed by code (time,
  length, named error signatures, where a marker came back, redirect kind),
  never the response's text and never a verdict.
- **The gate** (`engines/agent_pentest/gate.py`) refuses, before anything is
  sent: another host anywhere in a value (URL, host and port, address,
  e-mail), a path outside the scope or with climbing segments, headers outside
  a short allow-list (no `Host`, no auth), method-override fields, sign-in
  secrets, routes whose name says they do something, anything the injection
  proofs' payload rules call destructive, and requests beyond the run's
  allowance.
- **Reads only in this version.** POST, PUT, PATCH and DELETE are refused.
  Changing data needs clean-up that is proven to remove only the run's own
  objects, which composed requests do not have yet.
- **Never on production**, whatever approval exists: refused at the start
  route (422) and again in the gate.
- **`test_injection`** names a request the run sent and one of its inputs. The
  payloads come from the injection proofs' allow-list (ADR-026). Only a
  proof's outcome can create a finding. A negative is worded: "No proof with
  this class at this field. This does not show the field is safe."
- **Journal.** Every composed request, sent or refused, is a row in
  `pentest_requests` with masked values and a real date (30-day retention).
  The row is written before the request goes out; a run that cannot write it
  stops. `GET /api/scans/{scan_id}/pentest/requests` needs `scan:view`.
- **Status.** The run record counts requests sent and refused, and lists the
  injection classes that were asked for and not tested; any such class makes
  the run partial. Injection is never reported as complete.
- **Flag:** `agent_compose`, experimental, off by default; each run must also
  ask (`allow_composed_requests`, `injection_classes`).

### Owner decisions, taken on the cautious side

| Question | Taken |
|---|---|
| Who writes injection payloads | The proofs only; no model prefix or suffix yet |
| What the model sees of a response | Structure and code signals; no text |
| Writes by composed requests | None |
| Production | Refused |
| Source reading by the agent | Not built; opt-in per run when it is |
| Callback proofs for agent runs | Not offered; they say so and do not run |
| Default budgets | Unchanged (30 turns, 400k tokens, $2); 200 composed requests |

## Consequences

- A steered model can waste the run's allowance and nothing else: it cannot
  name another host, change data, confirm anything or hide what it asked for.
- The value rules are strict. A harmless search for the word "update", or a
  value shaped like a file name with a dot, is refused. Refusals are counted,
  so the cost can be measured before the rules are loosened.
- The model learns less from each response than a person would.

## Not built yet

- Provider work: thinking blocks, refusal as a stop reason, prompt caching,
  current model ids and prices.
- Source tools, chains with extracted values, `create_fields`, input-point
  list, retest of agent injection findings.
- Journal rows for logins, discovery and proof traffic (only composed
  requests are journalled).
- A real-model run. Everything is proven with a scripted model that also asks
  for forbidden things.

## Reversibility

Two-way. Off by default, one new collection, and the existing tools are
unchanged.
