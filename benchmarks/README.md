# FortKnoxx Benchmark Harness

Runs the SAST scanners against labelled datasets and reports recall, precision
and false-positive rate per scanner and weakness family. Live-scan benchmarks
are separate: see [`dast/README.md`](dast/README.md).

The datasets below are synthetic or close to it. For recall on real, publicly
fixed vulnerabilities see [`cve_corpus/`](cve_corpus/README.md).

## Datasets

| Dataset | Language | Labelled cases | Source |
| --- | --- | --- | --- |
| `owasp_benchmark` | Java | vulnerable and benign | pinned git commit |
| `juliet_java` | Java | vulnerable and benign, per testcase | archive with a pinned SHA-256 |
| `security_eval` | Python | vulnerable only | pinned git commit |
| `go_suite` | Go | vulnerable and benign | tracked in `datasets_local/` |

Fetched datasets live in `benchmarks/datasets/<name>/` and are not committed.

## Running

The harness needs Python 3.11, the backend's dependencies
(`backend/requirements-base.txt`; `backend/venv` is used when present), Semgrep,
and gosec with a Go toolchain for Go code. Run from the repository root.

```bash
make benchmark                                   # fetch the Java and Python datasets and run them
make benchmark DATASETS=owasp_benchmark          # one dataset
make benchmark SCANNERS=fortknoxx,semgrep        # scanner subset
make benchmark-go                                # the quick Go suite, no download
make benchmark-floors RESULTS="benchmarks/results/<run>/*.json"
make benchmark-test                              # the harness's own tests
```

Options for `python -m benchmarks.harness.runner` (or `BENCH_ARGS=` with make):

| Option | Effect |
| --- | --- |
| `--repeat N` | run each dataset N times and report min, median and max |
| `--publish-date YYYY-MM-DD` | also write `docs/benchmarks/history/<date>-<dataset>.json` |
| `--output-dir DIR` | where result files go (default `benchmarks/results`) |
| `--no-latest` | leave `docs/benchmarks/latest.md` alone |

## A run either measures everything or fails

If a requested engine is missing, times out, errors or writes output that cannot
be read, if a dataset is not fetched, or a scanner name is unknown, then that
dataset's files say `FAILED`, carry no table and give the reason, the exit code
is 1 and `latest.md` is not touched. The same applies to Semgrep ending with an
exit code other than 0 or 1 (unless every error names a single file) and to any
engine that reports it checked no files.

A successful run replaces only the sections of `latest.md` for the datasets it
measured. A section that lists a scanner the new run left out is kept.

An engine that does not apply (gosec without Go files, bandit without Python
files) is listed as `not_run`. One that skipped single files is `partial`, with
the files listed.

## What is in a result file

`benchmarks/results/<timestamp>/<dataset>.json` and `.md`:

* `overall` and `metrics`: per scanner, and per weakness family.
* **Precision (scorecard)**: a case counts only for its own weakness.
  **Precision (strict)**: other-family, unclassified, unlabelled and
  needs-review findings count against the scanner.
* `soundness`: vulnerable cases a raw scanner reported and the FortKnoxx
  pipeline then removed, with their ids.
* `engines`: how each engine ended.
* `provenance`: tool versions, a digest per Semgrep registry pack and local rule
  file, a digest of the scanned files and answer key, and the source commit and
  whether the tree had uncommitted changes.

The `fortknoxx` scanner is Semgrep, Bandit and Gosec plus the Java dataflow
detector, filtered by the dataflow verifier. The product's later triage stages
are not part of it.

## Floors

[`floors.yaml`](floors.yaml) holds the minimum recall and precision, the maximum
false-positive rate and the maximum number of soundness violations per dataset
and scanner. CI runs the Go suite against it on every pull request
(`.github/workflows/benchmark.yml`) and the large datasets nightly
(`benchmark-nightly.yml`).

Registry rules change upstream, so two runs of the same code can differ. Compare
the pack digests in the two result files to tell that apart from a code change.
