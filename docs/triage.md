# FortKnoxx Triage Engine

Cross-scanner deduplication, fingerprint-based LLM triage cache, and
declarative finding suppression.

## Pipeline

```
raw findings ─▶ fingerprint ─▶ dedup (by fingerprint)
            ─▶ apply .fortknoxx/ignore.yml
            ─▶ LLM triage (cached per fingerprint)
            ─▶ enriched findings + meta
```

Implemented in `backend/engines/triage/`. Single entry point:
`engines.triage.run_triage()`.

## Stages and switches

Everything is on by default. Order matters; see `services/scan_pipeline/refine.py`.

| Stage | Code | Result | Switch (`0` = off) |
| --- | --- | --- | --- |
| Paths, package merge | `finding_paths.py`, `advisories.py` | one finding per problem | - |
| Dummy secrets | `placeholder_secrets.py` | suppressed | `FORTKNOXX_PLACEHOLDER_SECRETS` |
| Secret grading | `secret_tier.py` | critical / high / needs review | - |
| Old secrets | `scanners/git_history.py` | only in Git history -> its own finding | - |
| Test code | `test_code.py` | needs review, except real keys | - |
| Dataflow | `dataflow_gate.py` | refuted -> suppressed | `FORTKNOXX_DATAFLOW_VERIFY` |
| ignore.yml | `ignore.py` | suppressed | remove the rule |
| Build and test packages | `dev_dependencies.py` | not shipped -> needs review | - |
| Go reachability | `reachability.py` | not called -> needs review | `FORTKNOXX_REACHABILITY` |
| Python and npm imports (ADR-033) | `reach/` | imported / no import found / unknown: shown and used for ordering, never demoted | `FORTKNOXX_IMPORT_REACHABILITY` |
| Human decisions | `services/triage_memory.py` | carried over | `FORTKNOXX_TRIAGE_MEMORY` |
| LLM review | `scan_pipeline/llm_review.py` | likely wrong -> needs review | `FORTKNOXX_TRIAGE` |
| Evidence gate | `evidence_gate.py` | no evidence -> needs review | `FORTKNOXX_EVIDENCE_GATE` |

Suppressed findings stay on the scan record with `suppressed_reason`; review
findings carry `review_reason`. A person's *confirmed* outranks every stage.

## Limits

- Reachability exists for Go only. Without a complete analysis (build error,
  files for another OS or build tag) nothing is demoted.
- The Go version in go.mod is a minimum, so standard-library advisories are one
  "check your Go version" item, not one finding each. It counts as a problem if a
  Dockerfile, CI file or toolchain line shows that this version builds the code
  (`go_version.py`), and goes to review otherwise.
- Test code is recognised by path only. A real problem in a file named like a
  test goes to review, also with a proven data flow.
- pip-audit checks only requirements with an exact version. Resolving the others
  means installing them, which runs code from the scanned repository.
- Go code: 22 of 22 real cases found with 1 false alarm on `go_suite`. The rules
  in `rules/fortknoxx/go-web-taint.yaml` and the guards in `dataflow/go_guards.py`
  were written with these cases at hand, so expect less on code nobody has looked
  at. The count is per labelled weakness: `files/path_base_good.go` also keeps a
  finding about another weakness, which isn't in it.
- Java: command-line, environment, file and database input is not treated as
  attacker input. Most of what is "missed" on Juliet is of this kind.

## Finding identity

`identity.py` hashes file, weakness and the five source lines around a finding
(for packages: name, version, advisory). Code added above doesn't change it;
editing the code itself does, and the finding is then shown again.

## CWE family map

`engines/triage/cwe_map.py` collapses ~80 CWE IDs into ~25 families
(`injection.sql`, `xss`, `auth.jwt`, `secrets.exposed`, etc.). Add new
mappings there as scanners surface unmapped CWEs.

## LLM triage cache

One LLM call per *unique* fingerprint and code. Verdicts are stored in
the `triage_cache` Mongo collection keyed by both, so a changed line within
15 lines of the finding is reviewed again. Re-scans of unchanged code cost $0.

A verdict alone never moves a critical finding, and a high one only at 90%
confidence or more (70% for the rest).

Verdict shape:

```json
{
  "verdict": "true_positive | likely_fp | needs_context",
  "confidence": 0.0,
  "reason": "<= 200 chars"
}
```

The prompt is fully deterministic (temperature 0, no random ordering)
so providers with prompt-side caching also amortise calls.

## .fortknoxx/ignore.yml

Per-repository suppression rules, version-controlled with the code.

```yaml
rules:
  - fingerprint: 9f3a1c0e2b8d4f60
    justification: "Reviewed 2026-04-12 — false positive in fixtures."
    owner: sharaj@mindtickle.com
    expires_at: 2026-07-12         # ISO date; expired rules emit a warning

  - cwe_family: xss
    path_glob: "src/legacy/**"
    justification: "XSS in tests is intentional fuzz input."
    expires_at: 2026-12-31
```

Rules match either by exact fingerprint *or* by `(cwe_family + path_glob)`.
Every rule needs a reason (`justification` or `reason`). A `cwe_family` rule
also needs an `expires_at` at most 365 days ahead and a `path_glob` that does
not match every file. A rule that breaks this hides nothing and is named in the
scan's status reasons. Expired rules are not enforced but are reported in
`triage.expired_rules`.

A pull request scan reads this file from the target branch, so a new or changed
rule counts once it is merged. A link is never followed.

Comments such as `nosec` or `nosemgrep` are honoured by repository scans (the
finding is listed as suppressed, stage `inline_comment`). A pull request scan
does not honour a comment the pull request adds.

## Tests

```bash
cd backend && venv/bin/python -m pytest tests/test_triage.py -q
```

17 unit tests covering fingerprint stability, CWE mapping, dedup,
ignore rules, LLM verdict parsing, and the end-to-end pipeline with no
LLM provider available.
