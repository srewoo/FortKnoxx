# ADR-020: A dismissal that would open the release gate needs a second person

- **Status:** Proposed
- **Date:** 2026-12-24
- **Deciders:** project owner (confirmed on 2026-12-23 that developers keep the right to dismiss)
- **Tags:** security, backend, authorization

## Context

`false_positive` and `resolved` take a finding out of the release gate. Any
principal with `vuln:update` could set them: a developer, or an agent (MCP)
token. A 10-character reason, or for confirmed -> resolved no reason at all,
turned a failing gate and pull request check green. The author of a vulnerable
change could approve their own change. Accepting a risk, by contrast, already
needs a permission and a stored approval.

## Constraints

- Developers keep the right to dismiss findings.
- False alarms must not block work for longer than it takes a reviewer to look.
- No new service or datastore; the accepted-risk flow stays as it is.

## Options considered

### Option A — Remove `vuln:update` from developers and agents

Simple, but takes away a right the owner wants kept, and every low finding
would need a lead.

### Option B — Second person for dismissals that would open the gate

Developers and agents still dismiss; a dismissal of a blocking finding is a
request until someone with `vuln:dismiss_blocking` approves it. About one
engineer-week including the UI.

### Option C — Do nothing

The gate stays advisory for anyone who holds a token.

## Trade-offs

| Dimension      | A                  | B                               | C       |
| -------------- | ------------------ | ------------------------------- | ------- |
| Security       | strong             | strong for blocking findings    | none    |
| Developer flow | every dismissal    | blocking findings wait          | instant |
| Reviewer load  | all                | blocking only                   | none    |
| Reversibility  | role change        | one environment variable        | -       |

## Reversibility

Two-way door. `FORTKNOXX_DISMISSAL_REVIEW=off` restores the old behaviour, and
the added `dismissal` field is ignored by it (requests already waiting still
have to be decided).

## Decision

Option B.

- A finding is **gate-relevant** if the release gate of its scan's profile would
  fail on it: a fail-on severity or a known-exploited vulnerability. A lead in
  "needs review" that the gate leaves out is not.
- `vuln:dismiss_blocking` belongs to admin and security lead, never to agent
  tokens or a token scope.
- Without it, `false_positive` or `resolved` on a gate-relevant finding creates a
  pending request. The finding shows the requested status and stays in the gate.
  Nobody decides their own request (same token or same user).
- `resolved` on a gate-relevant finding needs a reason. It is cleared without a
  reviewer only when a later completed repository scan of the same branch, in
  which every scanner that found it ran, reports nothing that could be it.
- A passing fix-and-retest proof is not a second person. For a caller without
  the permission it records a pending `resolved` request like any other.
- Dismissals that nobody reviewed do not teach the noisy-rule memory anything
  about findings that block; only reviewed ones can move such a finding to
  "needs review".
- `FORTKNOXX_DISMISSAL_REVIEW`: `gate_relevant` (default), `all`, `off`. An
  unknown value stops the application at boot instead of guessing. `off` is not
  recommended: one developer or agent token can then make any gate pass, and no
  record distinguishes a reviewed dismissal from an unreviewed one. It is an
  environment variable so that no API token can change it.

## Consequences

- Pull requests with a disputed blocking finding wait for a lead.
- Later scans inherit a waiting request; one answer settles all of them.
- A dismissal nobody reviewed (the finding was not blocking then) is not
  inherited by a finding that now blocks. Severity floors and CISA KEV are
  applied before that is judged; while the KEV feed is down, such a dismissal of
  a finding with a CVE is not inherited. A finding the evidence gate leaves out
  anyway (test code, a build-only dependency) keeps its dismissal.
- Dismissals made before this change are inherited as before. Teams that want
  them reviewed have to reopen them.
- Still open: a repository scan cannot tell a fixed flaw from a file the
  repository stopped scanning (for example through `.semgrepignore`); one person
  holding two unrelated tokens counts as two people.

## Follow-ups

- [ ] Review queue in the frontend
- [ ] Pass `FORTKNOXX_DISMISSAL_REVIEW` through `docker-compose.yml`
