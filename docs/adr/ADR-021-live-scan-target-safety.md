# ADR-021: What a live scan may be pointed at, and by whom

- **Status:** Proposed
- **Date:** 2026-12-24
- **Deciders:** FortKnoxx maintainers
- **Tags:** security, backend, dast

## Context

An audit reproduced these: a developer could relabel a production target as
staging (or leave the field out, which defaulted to staging) and scan it
without approval; agent tokens could do the same; any developer could point
write probes and ZAP attacks at any public site; the per-request
`allow_private` flag and the developer role opened internal addresses; with no
registered target the scan probed the host of the clone URL; write checks ran on
production; the API description of an API scan was fetched from anywhere.

## Constraints

- Passive checks must stay easy to run.
- The benchmark harness scans throwaway apps on a private Docker network.
- Rules hold when the scan starts and again when a worker takes it off the queue.

## Options considered

### Option A: tighten each route
Cheap, but queued scans and direct callers of the orchestrator would skip it.

### Option B: one policy, applied at the start, in the worker and around the orchestrator
A few small modules and one decorator.

### Option C: do nothing
Every finding above stays.

## Trade-offs

| Dimension     | A        | B                                   | C     |
| ------------- | -------- | ----------------------------------- | ----- |
| Security      | partial  | the listed bypasses are closed      | none  |
| Friction      | low      | publish a file; name steps in approvals | none |
| Reversibility | two-way  | two-way                             | n/a   |

## Reversibility

Two-way door. Stored data gains `authorization_id` on live scans and new
approval actions; nothing needs migrating.

## Decision

Option B, with these rules.

1. **Environment label.** Moving a target away from production, moving a
   production target to another scheme, host or port, pointing it at an API
   description elsewhere, or deleting a production repository needs
   `dast:run_prod`, which agent tokens never hold. Label and address changes are
   audited with actor, old and new value. An update without `environment` keeps
   the stored one; a target whose environment nobody stated is production.
   A target that shares a host name or a resolved address with a production
   target of the tenant is production too, at registration, at scan start, in
   the worker and in the orchestrator.
2. **Proof of control.** Any step beyond passive, read-only requests (ZAP active,
   write, injection and token probes, the access suite, Schemathesis, Nuclei)
   against a host that is not private needs the published-file proof of
   `services/target_ownership.py`. Otherwise the answer is 409 and names the file,
   its content and the check call. Without that proof ZAP only reads: it
   imports no API description, submits no POST form and runs no AJAX spider.
3. **Private addresses.** Only the repository's `allow_private_dast` opens them.
   Setting it, or pointing an allowed repository at another host or port, needs
   `dast:allow_private` (admin, security lead; never an agent) and is audited.
4. **Production.** A scan only reads unless the approval names `dast_write`
   (changes data) or `dast_active` (attack traffic) besides `dast`. A requested
   step without its name is refused with 403; the access suite runs read-only,
   and ZAP only reads without `dast_write`.
5. **No registered target, no scan.** The clone URL is never a fallback. A
   request may choose only the path: scheme, host and port are the registered ones.
6. **API description.** It must be on the target's origin or equal to the
   repository's registered `openapi_url`.
7. **One reading of an address.** `services/target_url.py` refuses backslashes,
   spaces, control characters, `@` and `%` in the host part, and rebuilds every
   address from the parts that were checked. Scanners get only the rebuilt one,
   because urllib3 and `urllib.parse` disagree about where a host ends. An
   IPv4-mapped literal is rewritten to its IPv4 address, and mapped and NAT64
   addresses are compared as the IPv4 server. Webhooks, exporters and the
   custom model endpoint may still carry a user name and password.
8. **Login addresses in a scan request.** A form `login_url` or an OAuth
   `token_endpoint` must be on the target's origin. An identity provider on
   another host is refused; there is no way to register one yet.

## Consequences

- Approvals created before this change allow read-only production scans.
- A public staging host needs the proof file once every 30 days before attack
  checks run.
- Not covered: ZAP, Schemathesis and Nuclei run outside the guarded HTTP client,
  so DNS pinning does not hold them to the address that was checked, and a
  redirect from a login address is followed by ZAP; GraphQL checks send read
  queries by POST, on production too. Nuclei follows redirects on the target's
  own host only, and never registers with public callback servers.
- Staging and production behind one load balancer or address are both treated
  as production.

## Follow-ups

- [ ] Frontend: default a new target to production, show the 409 text, offer the
      new approval actions.
- [ ] Put external scanners behind an egress proxy.
