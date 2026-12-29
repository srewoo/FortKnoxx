# ADR-030: Sign people in with OpenID Connect; tokens keep working

- **Status:** Proposed
- **Date:** 2026-12-28
- **Deciders:** product owner
- **Tags:** security, backend, frontend

## Context

Every credential was an API token. A token names no person, so the audit trail could not
say who acted, and "a second person approves" could only mean "a second token". The
browser cookie held the raw token, so signing out could not end a session.

## Constraints

- An install that uses only tokens keeps working, and no upgrade may lock anybody out.
- No hand-rolled protocol or token verification.
- MongoDB only (ADR-015); no new service.

## Options considered

### Option A - OIDC in the API with Authlib, server-side sessions in MongoDB
Pros: one issuer covers Okta, Entra, Google, Keycloak; sessions can be revoked.
Cons: we own the role mapping and session code.

### Option B - An authenticating proxy in front of the API
Pros: no protocol code. Cons: the proxy's headers become the credential, every install
needs the extra service, and tenants and roles still have to be mapped here.

### Option C - Do nothing
No new attack surface; the audit trail and two-person rules stay weak.

## Trade-offs

| Dimension     | A                        | B                      | C    |
| ------------- | ------------------------ | ---------------------- | ---- |
| Operations    | settings only            | another service        | none |
| Security      | our session code to keep | header trust to get right | no person identity |
| Reversibility | unset the issuer         | remove the proxy       | -    |

## Reversibility

Two-way. Unset `FORTKNOXX_OIDC_ISSUER` and sign-on is off, its sessions end, and tokens
work. Old code ignores the new collections and fields; it also ignores token owners, so
revoke the tokens of anyone who should lose access before rolling back (disabling a user
does this).

## Decision

Option A. Authorization code with PKCE; accounts keyed on issuer and subject, never
e-mail; roles from a role map, bootstrap list or an administrator; opaque server-side
sessions with a CSRF token; personal API tokens that never exceed their owner.

Choices worth knowing:

- Off unless the issuer is set and `FORTKNOXX_EXPERIMENTAL` names `sso`.
- Tokens from the environment stay on by default. That is the way back in.
- The session cookie is now an opaque id for token sign-in too. Old cookies stop working
  once; a script that used the cookie now has to send `X-CSRF-Token`.
- A personal token stops after 30 days without its owner signing in: nothing tells us
  when somebody leaves the provider.
- Without sign-on, two-person rules keep comparing tokens, and say so.

## Consequences

Actions name a person. Removal at the provider takes effect at the next sign-in, so an
open session lasts up to 8 hours and a personal token up to 30 days unless the user is
disabled here. One issuer only; no SCIM; no sign-out at the provider. Rate limits on
sign-in are per API process.

## Follow-ups

- [x] Run against Keycloak 26.3 (2026-12-28): roles from groups, a user without a role, a
      replayed callback, own tokens, disabling a user, sign-out.
- [ ] Run against one of Entra or Okta, and with MFA, before raising the tier.
- [ ] Authlib 1.10 once its client changes have been reviewed.
