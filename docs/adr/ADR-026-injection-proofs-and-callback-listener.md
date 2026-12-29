# ADR-026: Injection proof checks and the callback listener

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** to be named at review
- **Tags:** backend, security, deployment

This record covers two halves of one feature. Part A (the callback listener) is
decided and built. Part B (the injection checks that use it) is written by the
work that builds them.

# Part A: the callback listener

## Context

Blind flaws (SSRF, XXE, command injection) return nothing to the scanner; the
only evidence is the target contacting somewhere else. `apps/oob-server` records
HTTP callbacks, but had no DNS listener and was not part of any deployment. A
target that only resolves a payload's hostname (outbound HTTP blocked, or a
lookup with no fetch) left no trace.

## Constraints

- Self-hosted: scan target names and timing must not go to a third party.
- The listener faces scan targets, possibly the whole internet, and DNS has no
  authentication. It must add as little parsing and privilege as possible.
- It should not reach MongoDB, Redis or the Docker socket (ADR-012).
- Off by default, and experimental (`feature:oob_server`, ADR-014).

## Options considered

### Option A — Own minimal authoritative DNS responder in `oob-server`

Parse one question and the EDNS OPT record; answer one address for one zone.
**Pros:** no new runtime dependency; every accepted input is visible in one
~120-line file; same process and storage as the HTTP capture. **Cons:** we own
the wire format and its edge cases. **Cost:** under one week.

### Option B — The same listener built on `dnspython`

**Pros:** mature parser, already pinned in the backend (`dnspython==2.7.0`).
**Cons:** puts a general DNS toolkit (every record type, DNSSEC, TSIG, zone
transfer parsing) behind an unauthenticated port to serve one query shape.
**Cost:** slightly less than A.

### Option C — Use a public interaction service (interactsh)

**Pros:** nothing to host, no DNS delegation. **Cons:** sends the customer's
target names to an outside party; needs the interactsh registration and
encryption protocol. **Cost:** about one week for the client.

### Option D — Do nothing

HTTP callbacks only, and nothing deploys the server. Lookup-only targets stay
invisible and each operator wires the service up by hand.

## Trade-offs

| Dimension     | A: own parser        | B: dnspython          | C: public service | D: nothing |
| ------------- | -------------------- | --------------------- | ----------------- | ---------- |
| Attack surface | Small, ours         | Large, maintained     | None of ours      | None       |
| Dependencies  | None at run time     | One                   | External service  | None       |
| Data handling | Stays in the install | Stays in the install  | Leaves it         | Stays      |
| Protocol risk | Our bugs             | Low                   | Low               | -          |
| Reversibility | Easy                 | Easy                  | Easy              | Easy       |

## Reversibility

Two-way door for the parser: `dns_wire.py` is the only file that reads the wire,
and `dnspython` can replace it without changing anything else. One part is harder
to undo: once targets hold payloads under a public domain, changing that domain
loses the callbacks still in flight. Session TTLs (24 hours at most) bound it.

## Decision

Build our own minimal authoritative responder over UDP and TCP inside
`oob-server`, and ship the server as an opt-in compose service on its own
networks.

- `dnspython` is a test-only dependency: tests build real packets with it, and
  also use `dig`.
- TCP is served as well as UDP (RFC 7766).
- An EDNS query gets a minimal OPT record back (RFC 6891 s6.1.1); options are
  not parsed. An unknown EDNS version gets `BADVERS`.
- Every name in the zone resolves to the configured address, so answers reveal
  nothing about which cids exist. Other names are `REFUSED`; malformed packets
  are dropped.
- DNS has its own rate-limit buckets: a forged UDP source must not be able to use
  up what an address or cid is allowed over HTTP. Lookups of live payload names
  are counted apart from other names, so noise cannot silence a callback. Under a
  flood this answers a live cid and not an unknown one, which tells something only
  to a caller who already holds the 128-bit cid.
- Rate-limited callbacks are counted and returned with the poll (`dropped`), and
  a loopback `public_base` is logged and returned with the session (`warnings`).
  Both mean silence is inconclusive. A loopback address is not refused: a target
  on the same machine is a legitimate test setup.
- DNS and HTTP records are capped separately; identical lookups are kept once.
- Compose: profile `oob`; an internal `oob_link` network to the backend and scan
  workers, a routed `oob_public` network for the published ports, never the
  default network. Ports bind to loopback until the operator sets
  `FORTKNOXX_OOB_BIND`. Port 53 is mapped outside the container, which stays
  unprivileged.

## Consequences

- Lookup-only callbacks are now visible (`via: "dns"`).
- **A DNS hit is weaker evidence than an HTTP hit.** Safe code often resolves a
  URL's host in order to refuse it. A check must not call a flaw confirmed on a
  DNS hit alone.
- The listener shares a network with the backend (the backend has to call it), so
  a compromised listener can reach the authenticated API.
- It shares no network with the datastores, but that is not isolation:
  `oob_public` is a routed bridge, and a container on it can reach ports other
  containers publish on the host's interfaces. The default compose file now
  publishes no database port; an operator who publishes one must keep it on
  `127.0.0.1`. Based on Docker's bridge driver
  documentation; not tried with running containers.
- Behind Docker's port forwarding or a proxy, the recorded source address, and so
  the per-source rate limit, may be the forwarder's.
- Storage is still in memory: one replica, and a restart loses live cids. A
  callback sent across a restart is missed, which a scan must not read as safe.
- Operators who want DNS need a delegated subdomain and port 53. HTTP callbacks
  need neither.

## Follow-ups

- [x] DNS listener, settings, tests (`apps/oob-server`)
- [x] Compose service and networks, `backend/tests/test_compose_oob.py`
- [x] README: setup, limits, what a DNS hit proves
- [x] CI job for `apps/oob-server` tests
- [x] The client counts only an HTTP hit as a fetch (`wait_for_hit`)
- [x] The database publishes no host port (checked in `test_compose_oob.py`)
- [x] A live scan carries one callback session (`engines/api_testing/oob_oracle.py`), behind
      `FORTKNOXX_EXPERIMENTAL=oob_server`; silence, a lookup alone or a listener that does not
      answer is reported as undecided
- [x] A check that asks for a callback address (Part B: FK-INJ011, FK-INJ020, FK-INJ030)
- [ ] Readers of callback results that still treat silence as "no callback" must report it
  as "could not decide" (Part B). This includes the one existing callback check,
  `engines/api_testing/checks/llm_output_tests.py` (FK-LLM004 and FK-LLM005): it
  uses `wait_for_hit` and records "no callback" even when callbacks were dropped
  or targets cannot reach the listener. It does not run today, because nothing
  constructs the client, and it must move to `wait_for_callback` before one does.

# Part B: injection proof checks

Status: Proposed. Built behind `FORTKNOXX_EXPERIMENTAL=injection_proofs`, off by default.

## Context

The live scan proved access-control flaws and left injection to ZAP and Nuclei, whose
alerts are not proofs: they report a pattern in one response. The product's rule is
that only a proven finding reaches the main list (`engines/api_testing/proof.py`).

## Options considered

1. **Checks on the proof protocol, in `engines/api_testing/checks/`** (chosen). Baseline,
   control and attack for every class, with the evidence chain every other proof has.
2. **Rely on ZAP's active scan.** No control request, no per-class "did not run" status,
   and its payload set is not ours to bound.
3. **A separate injection engine.** A second place for proofs, evidence and status.
4. **Do nothing.** Injection stays "ZAP said so".

## Decision

Eight classes, each a `ProofTest`. A single odd response is never a finding:

| Class | Proof | Control that must fail | Best outcome |
|---|---|---|---|
| SQL injection, FK-INJ001 | a true condition changes the answer, a false one does not | two unknown values get the same answer | confirmed |
| SQL injection, FK-INJ002 | a database's own error text | the same value with a letter added | likely |
| SQL injection, FK-INJ003 | a delay, twice, of most of the wait asked for | the same input with a wait of zero | confirmed |
| Command injection, FK-INJ010 | as FK-INJ003, with `sleep` | wait of zero | confirmed |
| Command injection, FK-INJ011 | a fetch of an address made for the request | the address as plain text | confirmed |
| SSRF, FK-INJ020 | a fetch of an address made for the request | an address never sent stays silent | confirmed |
| XXE, FK-INJ030 | a fetch of an external entity's address | the address as element text | confirmed |
| Template injection, FK-INJ040 | a product of two random numbers, expression gone | a sum with another result | confirmed |
| Path traversal, FK-INJ050 | the layout of `/etc/passwd` or `win.ini` | a made-up file name | confirmed |
| Open redirect, FK-INJ060 | `Location` names a `.invalid` host | a path on the application | confirmed |
| Reflected XSS, FK-INJ070 | the tag unescaped where a browser reads a tag | the marker without a tag | likely |

Decisions the design left to the owner, each taken on the cautious side:

- **Production:** the proofs are attack traffic. They need an approval that names
  `dast_active` and proof of control of the target (ADR-021), and send no request with a
  body there. The design's "never on production" was written before ADR-021 existed.
- **Profile:** they run only in a scan with the profile `active`.
- **Internal-address SSRF probes (FK-INJ021):** not built. Nothing points the target at
  a metadata or loopback address.
- **A database error alone** is "likely", not "confirmed".
- **Reflected XSS** is "likely": the page is read as text and no browser runs it.
- **Callback hits:** only a fetch (`path` or `host`) is proof. A `dns` hit, dropped
  callbacks, an unreachable listener or no listener leave the test undecided or not
  run, never "not vulnerable".
- **A class that could not run** (no fitting input, no listener) is a warning on the
  scan and a `not_run` entry with its reason. It does not make the scan partial; a
  spent request allowance does.

## Safety

- Payloads are templates registered at import (`injection_common.allow`); one that names
  a statement or command that changes data, or writes a file, is refused. A delay is at
  most 3 seconds.
- Requests go through the scan's guarded client and are refused for any origin but the
  target's. The listener is reached with its own client.
- Per scan: 150 inputs, 40 per class, 3000 requests (`FORTKNOXX_INJECTION_MAX_*`).
- Inputs whose address or name says they do something, and bodies that could touch an
  account or an existing record, are left out (`safe_get`, `request_seeds._may_write`).
- A system file returned by a traversal proof is not kept in the evidence.
- Timing uses the target's own answer time; the client's rate limit and back-off pauses
  are not counted.

## Consequences

- A boolean proof can also pass on a search syntax in which `OR` widens a result by
  design. That is a query the caller can change, but not necessarily SQL.
- Windows shells, stored (second-order) injection, multipart uploads and DOM XSS are
  not covered.
- Blind classes cost time: a callback proof waits up to 6 seconds per input.

## Reversibility

Two-way door: one flag, one option on the scan request, no stored data beyond findings
and the scan's `injection_proofs` summary.

## Follow-ups

- [ ] Retest registration for the FK-INJ ids (`engines/api_testing/retest.py`)
- [x] Benchmark run on Juice Shop and VAmPI (`benchmarks/dast/run.sh <out> <app> --injection`,
      2026-12-29). With the proofs on and no ZAP, Juice Shop's login SQL injection is confirmed
      from our own proof (Tier A 0/10 → 1/10); the search SQL injection stays "likely", because
      it is UNION-based and the boolean oracle cannot confirm it without a comment that the app
      answers with a 500. VAmPI stays 0/2 (its injection is in a path value that these candidates
      do not yet reach). No new false positive: main-list precision stayed 1.0 with hardening.
- [x] Fair budget shares between classes (`injection_runner.py`): the request allowance used to
      be spent in class order, so on a large app (Juice Shop, 42 inputs a class) SQL and command
      injection consumed it all and path traversal, open redirect and XSS never ran. Each class
      now has a guaranteed floor and draws the rest from a shared pool, so every class runs.
- [x] Confirm UNION-based SQL injection (Juice Shop search), not only boolean and error-based
      (`checks/injection_sqli.py`, FK-INJ004, 2026-12-29). A marker-row UNION proof picks a
      breaker and column count, then requires the random marker to come back in the body while a
      plain (unquoted) marker does not — so a reflected search term alone cannot trip it. It runs
      only where a lone quote already changes the answer, and finds the column count with an
      `ORDER BY` binary search before sending one marker UNION, rather than trying every breaker and
      count blind. Each wrong count is a database error that makes the throttle back off on a route
      that usually works, so the blind sweep cost ~28 min of pauses on Juice Shop's search; the
      targeted probe cut the whole `--injection` scan from ~36 min to ~8 min with the same finding.
      With the proofs on and no ZAP, Juice Shop's search SQL injection is confirmed: **Tier A 1/10 →
      2/10** (login + search), main-list precision unchanged at 0.80.
- [x] Reach injection in a path value (VAmPI `GET /users/v1/{username}`) (`services/live_injection.py`,
      2026-12-29). The live harvest returns nothing for VAmPI, so the `/users/v1/{username}`
      candidate was never built; the stage now also feeds the known API-spec routes (path templates
      with `{...}`, GET/ANY) as candidates. The boolean proof then confirms VAmPI's username SQL
      injection: **Tier A 0/2 → 1/2**, main-list precision rose to 0.571 (only the new true finding
      was added, no false positive).
- [ ] A control in the Run sub-tab to ask for the proofs
- [ ] FK-LLM004 and FK-LLM005 moved to `wait_for_callback` (see Part A)
