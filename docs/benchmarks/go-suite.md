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

## Results (2026-12-22)

| Tool | TP | FP | FN | TN | True positives suppressed |
| --- | ---: | ---: | ---: | ---: | ---: |
| gosec, raw | 13 | 6 | 9 | 14 | |
| gosec, verified | 13 | 3 | 9 | 17 | 0 |
| semgrep, raw | 8 | 5 | 14 | 15 | |
| semgrep, verified | 8 | 3 | 14 | 17 | 0 |
| fortknoxx (union), raw | 16 | 9 | 6 | 11 | |
| fortknoxx (union), verified | 16 | 5 | 6 | 15 | 0 |

The verifier only removes findings. It cannot reduce the false negatives.

## Safe cases still reported after verification (fortknoxx)

| Case | Verdict | Why it is kept |
| --- | --- | --- |
| `cmd_regexp_good` | confirmed | Regular-expression validation is not modelled |
| `path_guard_good` | unknown | `filepath.Join` + `strings.HasPrefix` guard is not proven |
| `sql_placeholders_good` | unknown | SQL text is built in a loop |
| `sql_sprintf_int_good` | unknown | Semgrep flags the `Sprintf` line, which has no sink |
| `xss_template_good` | unknown | Another file in the package builds an `href`, so HTML escaping is not trusted package-wide |
