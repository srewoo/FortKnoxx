# ADR-023: Request builder for live API testing

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, security, testing

## Context

The write and seeding checks send one generic body (`comment`, `message`,
`name`, `title`, `text`, `description`, `rating`) to every route. An API that
validates its input refuses it, so the check learns nothing, and some checks
then report the route as not vulnerable. Updates are always `PUT`, so a
`PATCH`-only route is never tested. The OpenAPI document that says what each
route accepts is read for route names only.

## Constraints

- A valid request does things: it can change records, send mail or take money.
- The description and every response come from the target: untrusted input.
- Never worse than today: a route accepted with the generic body must stay
  accepted.
- Only the legitimate request may be repaired. The attack replays it with the
  check's change.
- No model writes a request body (ADR-018). No new dependency.

## Options considered

### Option A: own deterministic builder over one intermediate shape

Every source (override, OpenAPI, recorded traffic, source code, observed
objects) becomes an operation shape with JSON Schema 2020-12 schemas. One
generator builds the smallest request. Pros: same input gives the same
structure, safety rules (ids, privileges, side effects) live in one place,
works without a specification. Cons: our code to maintain; does not satisfy
`pattern` or business rules. Cost: about 6 engineer-weeks for all units.

### Option B: a property-based generator (Schemathesis or hypothesis-jsonschema)

Pros: less schema code. Cons: random instead of smallest valid; covers the
specification source only; does not know that an id names another user's
record.

### Option C: an external stateful fuzzer (RESTler)

Pros: producer and consumer dependencies solved. Cons: sends its own traffic,
outside the egress guard, rate limit and evidence capture.

### Option D: do nothing

Write checks stay unable to test validating APIs, and say less than they seem
to.

## Trade-offs

| Dimension | A | B | C | D |
| --- | --- | --- | --- | --- |
| Acceptance on validating APIs | good with a specification or traffic | good with a specification | good | poor |
| Control over what is sent | full | partial | little | full |
| New dependencies | none | one or two | an external tool | none |
| Code to own | most | medium | integration | none |

## Reversibility

Two-way door. The builder is a package behind one protocol
(`RequestFactory`); the generic factory keeps today's requests, and the
feature flag (experimental) turns the rest off. Stored shapes can be derived
again. The one thing that cannot be undone is data a scan creates on a target,
which is why creating objects that cannot be deleted needs a per-route
permission.

## Decision

Build our own deterministic request builder (option A) in
`backend/engines/api_testing/builder/`, released as experimental.

Rules it keeps:

- A field that names a record is filled only with an id the scan may use, a
  value the object already holds, or the user's override. Never from the
  description and never made up.
- Rights (`role`, `admin`, `permission` and the like) are never made up, and
  `_method` is never sent.
- The description is bounded (depth, node budget), only local references are
  followed, `pattern` is never run, and it cannot choose the host. A shape
  over 256 KB is not used.
- A check whose legitimate request was not accepted is not decided, never
  passed.
- An attack replays the request the owner had accepted and saw persist: same
  fields, content type and address. It changes the fields seen to persist, not
  whatever built that request: a generic or lower-trusted body can be accepted
  for a field the described shape names.
- An object is called removed only when the application showed it. The target
  of a redirected create is listed, never deleted.
- No built request on a production or unlabelled target, nor on a route that by
  its name has side effects, unless that route is explicitly allowed.

## Consequences

Validating APIs can be tested, and each write operation can say why it was not.
More requests reach the target and more objects are created, so cleanup
accounting matters more. A stricter verdict rule will report more checks as
inconclusive that today read as clean.

The package lands in steps. Present now: shapes from OpenAPI 3 and Swagger 2,
imported traffic, handler source and observed objects; value generation,
encoding and change selection; storage of shapes, encrypted overrides and
attempt records; the sender; and `SchemaFactory`, which enforces the rules
above. Importing traffic now also stores the field names and types (never the
values) of accepted write requests.

With `FORTKNOXX_EXPERIMENTAL=request_builder`, a live scan of a target labelled
development or staging builds the access suite's creates (every check and the
canary seeding go through one creation ledger) and its cross-user `PUT` and
`PATCH` updates. Wherever the builder has nothing, or its request is turned
down, the check's own request is sent as before. With the flag off no scan
changes. The scan's summary says which write operations were built and which
were not (`request_building`). Not built yet: the stricter verdict rule, nested
collections, deletes with required parameters, the retest record, the agent,
and the coverage and override API.

## Follow-ups

- [x] Traffic, observed and source-code shapes; storage
- [x] Call `refresh_code_shapes` from the code scan
- [x] Creates and cross-user updates are built when the flag is on
- [ ] Deletes with required parameters through `RequestFactory`; mask bodies in evidence
- [x] Sender, rejection handling, dependency resolver, `SchemaFactory` with the
      production and side-effect rules
- [x] Live-scan wiring and a status block in the scan summary
- [ ] Verdict rule, retest record, nested collections, agent
- [x] Feature tier entry
- [ ] Coverage and override API, UI table
- [ ] Benchmark runs with the feature off and on
