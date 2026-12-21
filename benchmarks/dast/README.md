# DAST / live-scan benchmark (PRD Part II task 3.7)

Measures the access-control and business-logic gap (Tier B) that Phase 3
targets. Unlike the SAST benchmark (`make benchmark`), this one needs
**running apps**, so it is a human-run procedure, not a `make` target.

`ground_truth.yaml` is fixed **before** scanning — do not edit it to match a
run's output. `score.py` computes recall and precision the same way every
time.

## Targets

| App | How to run |
| --- | --- |
| Juice Shop v19.1.1 | `docker run -p 3000:3000 bkimminich/juice-shop:v19.1.1` |
| NodeGoat (held out) | `docker compose up` in `benchmarks/datasets/nodegoat` |
| VAmPI | `docker run -p 5000:5000 erev0s/vampi` (add a fetch entry first) |
| crAPI | OWASP crAPI `docker-compose.yml` (multi-service) |

Only NodeGoat and crAPI are "held out" — Juice Shop and VAmPI informed the
checks, so their numbers are a dev signal, not an honest recall claim.

## Procedure

1. Start the app; create two users (A, B) and, where the app has roles, an
   admin. Note their credentials.
2. Register the app as a repository with its `target_url` and (for a code
   checkout) its source, so route extraction and the intended-policy join
   run. Set `target_environment` to `staging` (never `production` for a
   destructive run).
3. Run a DAST scan with the access suite on:

   ```
   POST /api/scans/{repo_id}/dast
   {
     "profile": "safe",
     "enable_access_suite": true,
     "enable_write_access": true,
     "enable_nosql": true,
     "enable_jwt_tampering": true,
     "auth_config":           {"bearer_token": "<A>", "user_id": "<A id>"},
     "secondary_auth_config": {"bearer_token": "<B>", "user_id": "<B id>"},
     "admin_auth_config":     {"bearer_token": "<admin>"}
   }
   ```

4. Export the scan's findings to a JSON file and score it:

   ```
   python -m benchmarks.dast.score --app juice_shop --findings run.json
   ```

5. Record the numbers in this folder as `results/<app>-<date>.json` and copy
   the headline recall/precision into the README table. Do not hand-edit the
   scores.

## Targets to beat (from the plan, task 3.7)

- Juice Shop Tier B ≥ 8/16
- NodeGoat Tier B ≥ 3/6
- Main-list precision ≥ 60% (on the way to the 90% stretch goal)

The pre-work baseline was Juice Shop Tier B 1–2/16 and NodeGoat 0/6 at
35–37% precision. If a run misses the target, the miss list
(`unmatched_expected`) must explain why before the phase is called done.

## Safety

- The access suite seeds self-cleaning canaries and tracks every created
  object; it refuses to seed on a `production` target.
- Write, burst and race tests against `production` need an approval
  (`services/approvals.py`). Keep benchmark runs on staging.
