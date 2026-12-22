# DAST / live-scan benchmark (task 3.7)

Runs the production scan path against four deliberately vulnerable apps and
scores it against `ground_truth.yaml`, which was written from each app's
source and challenge docs **before** any scan. Never edit it to match a run.

| App | Role | Tier A | Tier B |
| --- | --- | ---: | ---: |
| Juice Shop v19.1.1 | development | 10 | 16 |
| VAmPI | development | 2 | 5 |
| NodeGoat | **held out** | 10 | 6 |
| crAPI | **held out** | 3 | 10 |

Checks may be tuned on the development apps only. Do not read the misses of
a held-out app while changing checks.

## Run

The apps and the scanner share a private Docker network. No port is
published, so nothing else on the machine or its network can reach them.

```bash
benchmarks/dast/targets.sh up vampi          # or juice_shop | nodegoat | crapi
benchmarks/dast/run.sh out/ vampi            # writes out/vampi.json (score + findings)
python3 benchmarks/dast/show.py out/ --misses
benchmarks/dast/targets.sh down all
```

crAPI's and VAmPI's source go in `benchmarks/datasets/{crapi,vampi}`
(`fetch.sh live`); it is used for route extraction, as in a real scan.

## How it is scored

`score.py` is strict: a case counts only for a main-list finding on the same
method and path with a matching test id or CWE. Precision covers the whole
main list after collapsing duplicates, and anything the ground truth doesn't
vouch for counts against it. Hardening findings (headers, cookie flags) are
reported separately.

## Status (2026-12-22): incomplete

A first baseline of the code at `57ecc1c`, in-process probes only (no ZAP):

| App | Tier A | Tier B | Main list |
| --- | --- | --- | --- |
| VAmPI | 0/2 | 0/5 | 3 findings, all hardening |
| NodeGoat | 2/10 | 0/6 | 5 findings: 2 real, 3 hardening |
| Juice Shop, crAPI | not finished | not finished | |

In the VAmPI run, route extraction found no routes in its source (connexion
apps declare them in an OpenAPI file the extractor did not pick up), so the
access suite had nothing to test.

**The plan's targets (Juice Shop Tier B ≥ 8/16, NodeGoat Tier B ≥ 3/6,
main-list precision ≥ 60%) are not met and not measured.** Also open from
task 3.5: value tampering (FK-BL013), response-only field injection
(FK-MA002), signature-strip and `crit` token checks, and wiring the existing
post-logout check into scans.

## Safety

- The access suite seeds self-cleaning canaries and tracks every created
  object; it refuses to seed on a `production` target.
- Write, burst and race tests against `production` need an approval
  (`services/approvals.py`). Keep benchmark runs on staging.
