# ADR-025: Test users sign in through a real browser

- **Status:** Proposed
- **Date:** 2026-12-28
- **Deciders:** product owner
- **Tags:** backend, security, deployment

## Context

A test user can only be saved when a plain HTTP client can sign in. Forms built
by script, multi-screen logins, redirect sign-on and many one-time-code screens
cannot be done that way, so the access proofs never run against those
applications.

## Constraints

- The page being loaded is hostile input. It must not run next to the database
  credentials, the vault key or other scans' files.
- Only the broker may start containers (ADR-012).
- Live-testing egress rules hold: registered target, pinned addresses.
- Off by default.

## Options considered

### Option A: one-shot container through the broker

A small runner (`apps/browser-runner`) with Playwright and Chromium, one job
directory in, one result out. The backend image does not change.

### Option B: a browser inside the backend or scan worker

Simpler to call. Puts Chromium parsing hostile content next to
`ENCRYPTION_MASTER_KEY` and Mongo.

### Option C: a long-running Playwright server

No authentication, a network path from backend to browser, state shared between
users.

### Option D: do nothing

Applications with a browser-only login stay untested when signed in.

## Trade-offs

| Dimension | A | B | C | D |
| --- | --- | --- | --- | --- |
| Blast radius of a browser exploit | one throwaway container | the backend | a shared service | none |
| Operations | one more image (3.8 GB on arm64) | backend image grows | one more service | none |
| Login latency | container start on each login | lowest | low | - |

## Reversibility

Two-way door: a recipe kind, one service directory and one broker profile.

## Decision

Option A.

- The runner gets a password and pre-computed one-time codes, never the secret.
- Its only way out is a proxy inside the container that connects to addresses
  the backend resolved and pinned.
- Its output is read as hostile: no links followed, size cap, strict schema,
  only expected header names.
- A login counts only when the existing verification passes: the recipe's
  `check_url` works for the session and not for a visitor. `check_url` is
  required. The existing mid-scan session watch then applies unchanged.
- Chromium's sandbox is always on. The broker adds a seccomp profile: Docker's
  default (from docker v26.1.0) plus one rule allowing `clone`, `setns`,
  `unshare` and `chroot`. There is no way to run without the sandbox.

## Crawl

A live scan with `enable_browser_crawl` (experimental flag `browser_crawl`) runs
the same runner under a second broker profile, as the first probe.

- The crawled page's browser context can reach nothing: its proxy refuses every
  connection. A request is sent only by the runner itself, after deciding on it.
  So what interception misses (shared workers, unload beacons) is not sent.
- Only GET, HEAD and OPTIONS to the target's own origin are sent. Writes are
  recorded as field names and types, never values, and dropped. Addresses whose
  name says they change something (`safe_get`) are not opened, redirects
  included. Controls with such words are not clicked, forms are not submitted,
  and nothing is clicked on production.
- A browser-login user signs in inside the crawl's container. With one session
  per user this ends the backend's session; the session watch signs in again.
- What the pages asked for is stored as `api_observed_routes`, counts only while
  the flag is on, and feeds the later probes. Held writes become known routes,
  so the access tests may try them under their own write rules.
- A crawl is `completed` only when every user's pages loaded and no budget cut
  it short.

Not covered: other origins (an API on a second host, scripts from a CDN),
screens behind a form submit, request values and content discovery.

## Script proof

`enable_client_xss` (flag `client_xss`, needs the crawl, an attack step under
ADR-021, never on production) puts payloads into the query and hash parameters
of pages the crawl saw, at most 60, as a visitor, through the same gate.

- The runner observes; the backend decides with the existing proof protocol.
- `confirmed` means script called a per-scan function in two fresh page loads,
  and the same payload in a parameter nothing reads loaded and did not. A load
  that failed is inconclusive. A policy that blocks the script is for review.
- A hostile page can read the function name from its own address and call it:
  it can only forge a finding about itself.

Not covered: stored XSS, POST bodies, headers, `postMessage`, search boxes,
pages only a signed-in user sees. A crawl with no page that has a parameter
reports the proof as not run.

## Consequences

- Browser traffic does not pass through `egress.py`: it is not rate limited, not
  in the request ledger and lacks `X-FortKnoxx-Scan`; the runner appends
  `FortKnoxx-Scan/<id>` to the User-Agent instead.
- The proxy constrains a well-behaved Chromium, not a compromised one. A
  firewall on `fortknoxx_scan_targets` is the operator's job.
- The base image's publisher calls it a testing image, not one for untrusted
  sites. Accepted with the isolation above.
- The target must be reachable both from the backend and from
  `fortknoxx_scan_targets`.

## Follow-ups

- [ ] Update the seccomp base to the daemon's current default and re-run
      `apps/browser-runner/spike.py`.
- [x] Hash-pin `apps/browser-runner/requirements.lock`.
- [x] Run the crawl through the real broker on a benchmark application (Juice
      Shop, 2026-12-28): 30 routes recorded, 4 writes held back, every other
      origin refused. The score did not change (`benchmarks/dast/README.md`).
- [ ] One real identity provider with TOTP before the tier moves to supported.
