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
- [ ] A scan constructs the client, and reports `wait_for_callback(...).undecided`
  as "could not decide" (Part B). This includes the one existing callback check,
  `engines/api_testing/checks/llm_output_tests.py` (FK-LLM004 and FK-LLM005): it
  uses `wait_for_hit` and records "no callback" even when callbacks were dropped
  or targets cannot reach the listener. It does not run today, because nothing
  constructs the client, and it must move to `wait_for_callback` before one does.

# Part B: injection proof checks

> **To be written by the work that builds the checks.** Not decided or built as
> part of Part A. It should record: why the checks live in
> `engines/api_testing/checks/` on the proof protocol rather than in ZAP or a new
> engine; the production policy; the opt-in for internal-address SSRF probes; and
> how the callback oracle weighs `dns` against `path` and `host` hits (see the
> consequences above).
