# Go regression suite (`go_suite`)

**This is not an independent measure.** The suite was written by the author of
the Go dataflow verifier. It is a regression signal: it shows that changes do
not hide the listed vulnerabilities or lose the listed false-positive
removals. It says nothing about precision or recall on real Go code, and there
is no independent Go ground truth in this repository.

- 42 labelled cases (22 vulnerable, 20 safe), one per file, in
  `benchmarks/datasets_local/go_suite/` (`labels.json`).
- Covers net/http, Gin (type-only local stub), `database/sql`, `os/exec`,
  `filepath`, `html/template`.
- Tools: gosec 2.31.0 (`backend/.tools/bin`), Semgrep 1.160.0 with the rule
  set in `backend/engines/sast_config.py`, Go 1.27.3. Registry rule packs may
  change between runs.

## Command

From the repository root:

```sh
T="$PWD/backend/.tools"
export PATH="$T/semgrep/bin:$T/bin:$PATH" FORTKNOXX_SEMGREP_BIN="$T/semgrep/bin/pysemgrep"
backend/venv/bin/python -m benchmarks.harness.runner \
  --datasets go_suite --scanners fortknoxx,semgrep,gosec --no-latest
backend/venv/bin/python benchmarks/datasets_local/go_suite/compare.py
```

The first command scores `gosec` and `semgrep` raw and `fortknoxx` verified.
The second prints raw against verified for each tool and exits 1 if any true
positive was suppressed.

## Results (2026-12-23, commit `fa1973d`)

| Tool | TP | FP | FN | TN | True positives suppressed |
| --- | ---: | ---: | ---: | ---: | ---: |
| gosec, raw | 13 | 6 | 9 | 14 | |
| gosec, verified | 13 | 1 | 9 | 19 | 0 |
| semgrep, raw | 22 | 8 | 0 | 12 | |
| semgrep, verified | 22 | 1 | 0 | 19 | 0 |
| fortknoxx (union), raw | 22 | 10 | 0 | 10 | |
| fortknoxx (union), verified | 22 | 1 | 0 | 19 | 0 |

An earlier run (2026-12-22) found 16 of 22 with 5 false positives. It predates
`rules/fortknoxx/go-web-taint.yaml` and `dataflow/go_guards.py`, which were
written with these cases at hand.

The verifier only removes findings. It cannot reduce the false negatives.

