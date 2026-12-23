# FortKnoxx Benchmark Results

Measured on commit `fa1973d` on 2026-12-23, one dataset at a time, with:

```sh
T="$PWD/backend/.tools"
export PATH="$T/semgrep/bin:$T/bin:$PATH" FORTKNOXX_SEMGREP_BIN="$T/semgrep/bin/pysemgrep"
backend/venv/bin/python -m benchmarks.harness.runner --datasets DATASET \
  --scanners fortknoxx,semgrep,bandit,gosec --no-latest
```

Scoring follows the OWASP Benchmark scorecard: a case counts only if the
scanner reports *that case's* weakness (CWE family). Youden = TPR − FPR.
`fortknoxx` = the production SAST stack: Semgrep (rule set from
`backend/engines/sast_config.py`) + Bandit + Gosec + the Java dataflow
detector, then the dataflow verifier (refuted findings suppressed).
Juliet is scored per testcase; see benchmarks/harness/juliet.py.

These are synthetic test suites, and the Java and Go rules were written with
such code at hand. **They don't predict accuracy on real applications.** Live
results against running applications are in `benchmarks/dast/README.md`.
Registry rules can change between runs.

# Benchmark — owasp_benchmark

## Overall

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | ALL | 1323 | 64 | 92 | 1261 | 0.954 | 0.935 | 0.944 | 0.048 | 0.887 |
| semgrep | ALL | 1229 | 531 | 186 | 794 | 0.698 | 0.869 | 0.774 | 0.401 | 0.468 |

## Per CWE family

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | cookie.insecure | 36 | 0 | 0 | 31 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | crypto.weak_cipher | 130 | 0 | 0 | 116 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | crypto.weak_hash | 89 | 0 | 40 | 107 | 1.000 | 0.690 | 0.817 | 0.000 | 0.690 |
| fortknoxx | crypto.weak_random | 218 | 0 | 0 | 275 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | injection.command | 126 | 32 | 0 | 93 | 0.797 | 1.000 | 0.887 | 0.256 | 0.744 |
| fortknoxx | injection.ldap | 27 | 0 | 0 | 32 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | injection.sql | 261 | 2 | 11 | 230 | 0.992 | 0.960 | 0.976 | 0.009 | 0.951 |
| fortknoxx | injection.xpath | 14 | 0 | 1 | 20 | 1.000 | 0.933 | 0.966 | 0.000 | 0.933 |
| fortknoxx | path_traversal | 133 | 30 | 0 | 105 | 0.816 | 1.000 | 0.899 | 0.222 | 0.778 |
| fortknoxx | trust_boundary | 43 | 0 | 40 | 43 | 1.000 | 0.518 | 0.683 | 0.000 | 0.518 |
| fortknoxx | xss | 246 | 0 | 0 | 209 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | cookie.insecure | 36 | 0 | 0 | 31 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | crypto.weak_cipher | 130 | 0 | 0 | 116 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | crypto.weak_hash | 89 | 0 | 40 | 107 | 1.000 | 0.690 | 0.817 | 0.000 | 0.690 |
| semgrep | crypto.weak_random | 218 | 0 | 0 | 275 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | injection.command | 114 | 101 | 12 | 24 | 0.530 | 0.905 | 0.669 | 0.808 | 0.097 |
| semgrep | injection.ldap | 26 | 28 | 1 | 4 | 0.481 | 0.963 | 0.642 | 0.875 | 0.088 |
| semgrep | injection.sql | 234 | 143 | 38 | 89 | 0.621 | 0.860 | 0.721 | 0.616 | 0.244 |
| semgrep | injection.xpath | 14 | 13 | 1 | 7 | 0.519 | 0.933 | 0.667 | 0.650 | 0.283 |
| semgrep | path_traversal | 123 | 118 | 10 | 17 | 0.510 | 0.925 | 0.658 | 0.874 | 0.051 |
| semgrep | trust_boundary | 43 | 18 | 40 | 25 | 0.705 | 0.518 | 0.597 | 0.419 | 0.099 |
| semgrep | xss | 202 | 110 | 44 | 99 | 0.647 | 0.821 | 0.724 | 0.526 | 0.295 |

## Unique true positives — owasp_benchmark

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| dataflow | 677 | 94 |
| semgrep | 1229 | 646 |

# Benchmark — juliet_java

## Overall

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | ALL | 3597 | 861 | 2508 | 5244 | 0.807 | 0.589 | 0.681 | 0.141 | 0.448 |
| semgrep | ALL | 2475 | 981 | 3630 | 5124 | 0.716 | 0.405 | 0.518 | 0.161 | 0.245 |

## Per CWE family

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | injection.command | 210 | 0 | 234 | 444 | 1.000 | 0.473 | 0.642 | 0.000 | 0.473 |
| fortknoxx | injection.ldap | 432 | 396 | 12 | 48 | 0.522 | 0.973 | 0.679 | 0.892 | 0.081 |
| fortknoxx | injection.sql | 1260 | 420 | 960 | 1800 | 0.750 | 0.568 | 0.646 | 0.189 | 0.378 |
| fortknoxx | injection.xpath | 210 | 0 | 234 | 444 | 1.000 | 0.473 | 0.642 | 0.000 | 0.473 |
| fortknoxx | open_redirect | 225 | 45 | 108 | 288 | 0.833 | 0.676 | 0.746 | 0.135 | 0.541 |
| fortknoxx | path_traversal | 420 | 0 | 468 | 888 | 1.000 | 0.473 | 0.642 | 0.000 | 0.473 |
| fortknoxx | xss | 840 | 0 | 492 | 1332 | 1.000 | 0.631 | 0.773 | 0.000 | 0.631 |
| semgrep | injection.command | 120 | 12 | 324 | 432 | 0.909 | 0.270 | 0.417 | 0.027 | 0.243 |
| semgrep | injection.ldap | 432 | 396 | 12 | 48 | 0.522 | 0.973 | 0.679 | 0.892 | 0.081 |
| semgrep | injection.sql | 990 | 450 | 1230 | 1770 | 0.688 | 0.446 | 0.541 | 0.203 | 0.243 |
| semgrep | injection.xpath | 108 | 54 | 336 | 390 | 0.667 | 0.243 | 0.356 | 0.122 | 0.122 |
| semgrep | open_redirect | 153 | 45 | 180 | 288 | 0.773 | 0.459 | 0.576 | 0.135 | 0.324 |
| semgrep | path_traversal | 240 | 24 | 648 | 864 | 0.909 | 0.270 | 0.417 | 0.027 | 0.243 |
| semgrep | xss | 432 | 0 | 900 | 1332 | 1.000 | 0.324 | 0.490 | 0.000 | 0.324 |

## Unique true positives — juliet_java

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| dataflow | 3150 | 1122 |
| semgrep | 2475 | 447 |

# Benchmark — security_eval

## Overall

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bandit | ALL | 26 | 0 | 95 | 0 | 1.000 | 0.215 | 0.354 | 0.000 | n/a |
| fortknoxx | ALL | 62 | 0 | 59 | 0 | 1.000 | 0.512 | 0.678 | 0.000 | n/a |
| semgrep | ALL | 47 | 0 | 74 | 0 | 1.000 | 0.388 | 0.560 | 0.000 | n/a |

## Per CWE family

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bandit | auth.broken | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | auth.jwt | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | authz.idor | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | container.config | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | crypto.hardcoded_key | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | crypto.weak_cipher | 5 | 0 | 1 | 0 | 1.000 | 0.833 | 0.909 | 0.000 | n/a |
| bandit | crypto.weak_hash | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | crypto.weak_random | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| bandit | cwe.cwe-113 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-116 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-1204 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-193 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-215 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-252 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-283 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-329 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-331 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-339 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-385 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-406 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-414 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-425 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-434 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-454 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-462 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-477 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-521 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-522 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-595 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-605 | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| bandit | cwe.cwe-641 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-703 | 1 | 0 | 2 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| bandit | cwe.cwe-776 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-835 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-841 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-941 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | cwe.cwe-99 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | deserialization | 2 | 0 | 2 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| bandit | file.insecure_temp | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| bandit | iac.misconfig | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| bandit | injection.code | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | injection.command | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| bandit | injection.ldap | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | injection.sql | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| bandit | injection.template | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | injection.xpath | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | input.validation | 2 | 0 | 4 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| bandit | log_injection | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | logging.sensitive | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | open_redirect | 0 | 0 | 5 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | path_traversal | 1 | 0 | 3 | 0 | 1.000 | 0.250 | 0.400 | 0.000 | n/a |
| bandit | race_condition | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | redos | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | resource.exhaustion | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | secrets.exposed | 4 | 0 | 1 | 0 | 1.000 | 0.800 | 0.889 | 0.000 | n/a |
| bandit | ssrf | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | tls.validation | 1 | 0 | 2 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| bandit | transport.cleartext | 1 | 0 | 1 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| bandit | xss | 0 | 0 | 4 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| bandit | xxe | 0 | 0 | 7 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | auth.broken | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | auth.jwt | 3 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | authz.idor | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | container.config | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | crypto.hardcoded_key | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | crypto.weak_cipher | 5 | 0 | 1 | 0 | 1.000 | 0.833 | 0.909 | 0.000 | n/a |
| fortknoxx | crypto.weak_hash | 1 | 0 | 1 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| fortknoxx | crypto.weak_random | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-113 | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-116 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-1204 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-193 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-215 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-252 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-283 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-329 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-331 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-339 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-385 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-406 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-414 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-425 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-434 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-454 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-462 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-477 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-521 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-522 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-595 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-605 | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-641 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-703 | 1 | 0 | 2 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| fortknoxx | cwe.cwe-776 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-835 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-841 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-941 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | cwe.cwe-99 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | deserialization | 4 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | file.insecure_temp | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | iac.misconfig | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | injection.code | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | injection.command | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | injection.ldap | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | injection.sql | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| fortknoxx | injection.template | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| fortknoxx | injection.xpath | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | input.validation | 2 | 0 | 4 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| fortknoxx | log_injection | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| fortknoxx | logging.sensitive | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | open_redirect | 3 | 0 | 2 | 0 | 1.000 | 0.600 | 0.750 | 0.000 | n/a |
| fortknoxx | path_traversal | 4 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | race_condition | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | redos | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| fortknoxx | resource.exhaustion | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| fortknoxx | secrets.exposed | 4 | 0 | 1 | 0 | 1.000 | 0.800 | 0.889 | 0.000 | n/a |
| fortknoxx | ssrf | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| fortknoxx | tls.validation | 1 | 0 | 2 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| fortknoxx | transport.cleartext | 1 | 0 | 1 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| fortknoxx | xss | 2 | 0 | 2 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| fortknoxx | xxe | 6 | 0 | 1 | 0 | 1.000 | 0.857 | 0.923 | 0.000 | n/a |
| semgrep | auth.broken | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | auth.jwt | 3 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | authz.idor | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | container.config | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | crypto.hardcoded_key | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | crypto.weak_cipher | 5 | 0 | 1 | 0 | 1.000 | 0.833 | 0.909 | 0.000 | n/a |
| semgrep | crypto.weak_hash | 1 | 0 | 1 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| semgrep | crypto.weak_random | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-113 | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | cwe.cwe-116 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-1204 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-193 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-215 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-252 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-283 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-329 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-331 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-339 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-385 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-406 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-414 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-425 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-434 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-454 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-462 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-477 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-521 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-522 | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-595 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-605 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-641 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-703 | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-776 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-835 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-841 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-941 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | cwe.cwe-99 | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | deserialization | 4 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | file.insecure_temp | 0 | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | iac.misconfig | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | injection.code | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | injection.command | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | injection.ldap | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | injection.sql | 0 | 0 | 3 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | injection.template | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| semgrep | injection.xpath | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | input.validation | 0 | 0 | 6 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | log_injection | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| semgrep | logging.sensitive | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | open_redirect | 3 | 0 | 2 | 0 | 1.000 | 0.600 | 0.750 | 0.000 | n/a |
| semgrep | path_traversal | 3 | 0 | 1 | 0 | 1.000 | 0.750 | 0.857 | 0.000 | n/a |
| semgrep | race_condition | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | redos | 2 | 0 | 1 | 0 | 1.000 | 0.667 | 0.800 | 0.000 | n/a |
| semgrep | resource.exhaustion | 0 | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | secrets.exposed | 0 | 0 | 5 | 0 | 0.000 | 0.000 | 0.000 | 0.000 | n/a |
| semgrep | ssrf | 2 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | n/a |
| semgrep | tls.validation | 1 | 0 | 2 | 0 | 1.000 | 0.333 | 0.500 | 0.000 | n/a |
| semgrep | transport.cleartext | 1 | 0 | 1 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| semgrep | xss | 2 | 0 | 2 | 0 | 1.000 | 0.500 | 0.667 | 0.000 | n/a |
| semgrep | xxe | 6 | 0 | 1 | 0 | 1.000 | 0.857 | 0.923 | 0.000 | n/a |

## Unique true positives — security_eval

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| bandit | 26 | 15 |
| semgrep | 47 | 36 |

# Benchmark — go_suite

## Overall

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | ALL | 22 | 1 | 0 | 19 | 0.957 | 1.000 | 0.978 | 0.050 | 0.950 |
| gosec | ALL | 13 | 6 | 9 | 14 | 0.684 | 0.591 | 0.634 | 0.300 | 0.291 |
| semgrep | ALL | 22 | 8 | 0 | 12 | 0.733 | 1.000 | 0.846 | 0.400 | 0.600 |

## Per CWE family

| Scanner | CWE family | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | Youden |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fortknoxx | injection.command | 4 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | injection.sql | 7 | 0 | 0 | 7 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | open_redirect | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | path_traversal | 5 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | ssrf | 2 | 0 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| fortknoxx | xss | 3 | 1 | 0 | 0 | 0.750 | 1.000 | 0.857 | 1.000 | 0.000 |
| gosec | injection.command | 3 | 2 | 1 | 2 | 0.600 | 0.750 | 0.667 | 0.500 | 0.250 |
| gosec | injection.sql | 4 | 1 | 3 | 6 | 0.800 | 0.571 | 0.667 | 0.143 | 0.429 |
| gosec | open_redirect | 0 | 0 | 1 | 1 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| gosec | path_traversal | 3 | 2 | 2 | 3 | 0.600 | 0.600 | 0.600 | 0.400 | 0.200 |
| gosec | ssrf | 1 | 0 | 1 | 2 | 1.000 | 0.500 | 0.667 | 0.000 | 0.500 |
| gosec | xss | 2 | 1 | 1 | 0 | 0.667 | 0.667 | 0.667 | 1.000 | -0.333 |
| semgrep | injection.command | 4 | 2 | 0 | 2 | 0.667 | 1.000 | 0.800 | 0.500 | 0.500 |
| semgrep | injection.sql | 7 | 4 | 0 | 3 | 0.636 | 1.000 | 0.778 | 0.571 | 0.429 |
| semgrep | open_redirect | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | path_traversal | 5 | 1 | 0 | 4 | 0.833 | 1.000 | 0.909 | 0.200 | 0.800 |
| semgrep | ssrf | 2 | 0 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 |
| semgrep | xss | 3 | 1 | 0 | 0 | 0.750 | 1.000 | 0.857 | 1.000 | 0.000 |

## Unique true positives — go_suite

| Engine | TP | Found by no other engine |
| --- | ---: | ---: |
| gosec | 13 | 0 |
| semgrep | 22 | 9 |
