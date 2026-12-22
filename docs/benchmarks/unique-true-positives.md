# Unique true positives per engine

Computed 2026-12-22 from the recorded run `20261130T112144Z` (the run behind
`latest.md`), without re-scanning:

    PYTHONPATH=backend backend/venv/bin/python -m benchmarks.harness.uniqueness \
        benchmarks/results/20261130T112144Z/{owasp_benchmark,juliet_java,security_eval}.json

"Found by no other engine" = vulnerable cases only that engine reports (same
CWE family), in the product view after dataflow triage. Union per dataset
matches `latest.md` (OWASP 1,323 TP; Juliet 3,429; SecurityEval 62). From
now on `make benchmark` appends this table to each dataset's summary.

## Unique true positives — owasp_benchmark

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| dataflow | 677 | 94 |
| semgrep | 1229 | 646 |

## Unique true positives — juliet_java

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| dataflow | 2970 | 954 |
| semgrep | 2475 | 459 |

## Unique true positives — security_eval

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| bandit | 26 | 15 |
| semgrep | 47 | 36 |

Reading: the Java dataflow detector is not redundant with Semgrep (94 OWASP
and 954 Juliet cases nobody else finds), and Bandit adds 15 SecurityEval
cases Semgrep misses. Gosec has no Go dataset yet, so its value is unmeasured.
