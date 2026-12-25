# ADR-031: Notifications and tickets go through an outbox in MongoDB

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, data, security

## Context

The only way FortKnoxx tells anyone anything is `/webhooks`: one attempt, sent
from inside the scan path, with no record of what was delivered. Users need
Slack, Teams, e-mail, signed webhooks and Jira issues. Scans end in many places
(queued, live, agent, runner, recovery, cancel), and several of those are being
changed at the same time.

## Constraints

- No new infrastructure (ADR-017: MongoDB is the queue).
- A notification failure never changes a scan's status or a verdict.
- A ticket is not a security decision: nothing read from Jira reaches triage or the gate.
- Destination URLs and tokens are credentials; the operator's internal network must
  not be reachable by a tenant.

## Options considered

### Option A — Send from each scan path

A call wherever a scan ends. Small, but every new path can forget it, a crash
between "scan stored" and "message sent" loses the event, and retries live in
the scanning process.

### Option B — Reconciler over finished scans plus a delivery queue in MongoDB

One process (holding a lease) turns finished scans into delivery rows with a
unique key, then marks the scan. Workers claim rows with a lease, as the scan
queue does. About 2-3 engineering weeks in all.

### Option C — Kafka or Redis with a job library

Proven, but a new service to run for a few messages a minute.

### Option D — Do nothing

`/webhooks` keeps losing events silently; users poll the UI.

## Trade-offs

| Dimension      | A: in the scan path | B: outbox in Mongo | C: broker      | D: nothing |
| -------------- | ------------------- | ------------------ | -------------- | ---------- |
| Lost events    | on any crash        | no                 | with an outbox | all        |
| Delay          | none                | seconds            | none           | -          |
| New operations | none                | none               | one service    | none       |
| Reversibility  | two-way             | two-way            | hard           | -          |

## Reversibility

Two-way door: the queue is four collections behind `services/notify`, and the
feature is experimental and off by default.

## Decision

Option B.

- `services/notify` owns destinations (`notify_destinations`), the queue
  (`notify_deliveries`), the seen ledger (`notify_seen`), ticket links
  (`ticket_links`) and the dispatcher lease (`notify_lease`).
- The dispatcher runs in the API process, never in `scan-worker`, which reads
  untrusted code.
- Delivery is **at least once**: chat and mail can repeat after a crash between
  the send and its record; webhooks carry a stable delivery id.
- One way out (`services/notify/outbound.py`, `smtp.py`): resolve once, check
  every address, connect to that one, no redirects, no proxies. Private
  addresses only for hosts in `FORTKNOXX_NOTIFY_PRIVATE_HOSTS`; loopback,
  link-local, metadata and `100.64.0.0/10` never.
- Messages are cut and masked when queued, so the queue holds nothing that may
  not be sent. No snippets or evidence; no description of live, agent or
  AI-written findings.
- Retries after 30 s, 2 min, 10 min, 30 min, 2 h and 6 h, then dead. A delivery
  whose sender died six times is dead too. A broken destination keeps its
  deliveries waiting for up to seven days.
- Nothing inbound from Jira or chat; Jira status is for display only, read every
  15 minutes. Issues are commented on, never moved, closed or reopened.
- One issue per finding or per package. A link is stored before Jira is asked,
  and a lost answer is found again by a label naming the installation, tenant,
  destination, repository and finding; only an issue the integration account
  created is taken over. Cloud search can lag, so a repeat waits 60 seconds.
- A Jira destination is checked against Jira when it is saved, so a project that
  cannot take issues is refused then.
- `/webhooks` stays as it is (same events and payload, on without the feature)
  but hardened; it moves onto the queue when this feature leaves experimental.

## Consequences

- No message means nothing was learned, not that a scan passed.
- Installations that reach the internet only through an HTTP proxy cannot
  deliver: the guarded client ignores proxy settings. This now applies to
  existing webhooks too.
- A lost dispatcher is replaced after 60 seconds.
- Queue depth has no metric or alert yet.
- A finding over a rule's per-scan ticket limit is counted in the chat and mail
  message and gets no issue later on its own; a person can ask for one.
- Changing a Jira destination's address or flavour marks its issues as missing
  (`destination_moved`): issue ids mean nothing on another instance.
- Titles keep names (paths, packages, advisory ids), at a price the owner should
  accept or refuse: a random token split into short parts is still not masked when
  at least half of its parts are only letters or only digits, and about one random
  file name in seven (16 characters; fewer when longer) with a source-file ending
  reads like a class name and is kept. A few real names with many numbered parts
  are masked.

## Follow-ups

- [ ] The settings and scan-page UI (design unit 8, frontend half)
- [x] `emit` calls from the dismissal-review and target-approval services (`services/review_events.py`):
  `dismissal.review_requested`, `dismissal.decided`, `approval.granted`, `approval.revoked`.
  `approval.requested` stays unused: approvals are granted directly, there is no request to wait on.
- [ ] A run against real Jira, Slack, Teams and SMTP before "supported"
- [ ] `docs/notifications.md`
