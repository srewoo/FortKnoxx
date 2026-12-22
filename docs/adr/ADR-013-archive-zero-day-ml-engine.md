# ADR-013: Archive the zero-day ML engine

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @sharaj
- **Tags:** scope, ml, benchmarks

## Context

`backend/engines/zero_day` (5,517 lines, 18 MB of checkpoints) combined a
regex pattern matcher with a graph neural network, ran by default on every
scan (`enable_zero_day_detector=True`), and pulled torch, torch-geometric
and transformers into the default install. Nothing in `benchmarks/` measured
it, while the rest of the SAST stack publishes its numbers.

## Measurement

The engine was run through the benchmark harness on SecurityEval (it reads
only `.py` files, so OWASP Benchmark's Java gives it nothing), scored with
the same CWE-family matching as every other scanner, on 2026-12-21.

- The GNN put the **same 18 labels on every one of the 121 case files**:
  2,178 of its 2,195 predictions. Across all 504 Python files in the dataset
  directory it produced only 3 distinct label sets.
- Every GNN confidence lay between **0.50 and 0.52**, against a 0.5
  threshold: the output of an untrained network, not a detector.
- The 8 "unique" true positives it scored over Semgrep, Bandit and the
  FortKnoxx stack came from labelling every file with every class.
- The regex half produced 45 hits, all on patterns Semgrep and Bandit
  already cover.

## Options considered

### Option A — Archive: remove from main, keep in history (selected)
### Option B — Keep as an opt-in experimental feature
Would need a retrained model and published numbers first; nothing today
justifies the 5,500 lines or the multi-GB dependency.
### Option C — Do nothing
Keeps a default-on scanner that labels every file as every vulnerability.

## Reversibility

Two-way door. The full engine is in commit `a014340`:

    git checkout a014340 -- backend/engines/zero_day backend/requirements-ml.txt

## Decision

Option A.

- Deleted `backend/engines/zero_day`, `requirements-ml.txt`, the
  `/api/model/*` endpoints, the startup model loader, the
  `enable_zero_day_detector` setting, the unified-scan `enable_zero_day`
  option and the UI toggles.
- `scikit-learn` moved to `requirements-base.txt`: the business-logic
  engine (`engines/logic/behavior_learner.py`) uses it.
- Stored scans that contain zero-day findings still render; the UI keeps the
  display label.

## Consequences

- The backend image no longer installs torch (multi-GB smaller, much faster
  builds).
- Reviving ML detection means a new ADR with benchmark numbers that beat the
  existing stack on findings it misses.
