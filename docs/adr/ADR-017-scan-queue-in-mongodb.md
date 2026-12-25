# ADR-017: Scan queue in MongoDB

- Status: Proposed
- Date: 2026-12-23

## Context

Repository scans ran as background tasks of the API process. A restart lost
them, the clone kept the request open, any number of scans could run at once,
and the "diff" endpoint stored a scan nobody executed. The unused `backend/jobs`
package offered a queue, but it lived in memory: its Redis option never stored
anything in Redis.

## Options

1. **Do nothing.** Lost scans, no pull request scans.
2. **Redis with a job library (RQ, arq, Celery).** Proven. It adds a second
   source of truth next to the scan record, and Redis becomes required for local
   development, where `start_servers.sh` doesn't start it.
3. **The scan record is the queue entry.** Claimed with one atomic update,
   leased, renewed every 30 seconds.

## Decision

Option 3 (`services/scan_queue.py`, `services/scan_worker.py`). Scans take
minutes and come in at a few per minute at most, far below the rate at which a
database queue is a problem. The status people see and the state of the queue
can't disagree.

- A worker runs inside the API by default. Docker Compose runs `scan-worker`
  containers instead, so a scanner that runs out of memory can't stop the API.
- A scan whose worker dies is started again once. A second loss ends it as failed.
- Everything a scan writes is limited to its worker and attempt, so a worker
  that lost the scan can't overwrite the result of the one that took over.
- Pull requests go first, except when another scan has waited for ten minutes.
  A newer commit cancels the scan of the older one.
- Scanners read unreviewed code, so they start with a short list of environment
  variables and never with the server's secrets (`utils/scanner_env.py`).
- Live scans whose request carries login details of the target stay in the API
  process: those details must not be stored.
- Amended 2026-12-23: a live scan that logs in the repository's saved test
  users, or needs no login, is queued as kind `live` (`services/live_jobs.py`).
  Its stored options hold nothing secret; the worker logs the saved users in
  again. Like other jobs it is started once more if its worker is lost, so a
  check that changes data may run twice. Agent-driven runs (ADR-018) are not
  queued yet.

## Consequences

- One poll per second and idle slot; the index on `status` and priority keeps it cheap.
- A lost worker on another machine is noticed after five minutes.
- Queue length has no metric or alert yet.
- Reversible: a job library can replace `claim` and `renew` without changing the jobs.
- `backend/jobs` is removed; nothing called it.
