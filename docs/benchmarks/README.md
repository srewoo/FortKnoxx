# FortKnoxx Benchmark Results

* `latest.md`: the published SAST figures. A successful `make benchmark`
  replaces the sections of the datasets it ran and keeps the others; a failed run
  changes nothing. A section is also kept when the new run did not measure a
  scanner it already lists.
* `history/`: one small summary per published run and dataset (metrics, tool and
  rule versions, dataset digest, source commit, date). Commit these so a figure
  quoted in a document can be traced to its run.
* `go-suite.md`, `unique-true-positives.md`: written by hand.

To publish a run:

```bash
make benchmark BENCH_ARGS="--publish-date $(date +%F)"
```

How the harness works, what makes a run fail and the floors it is held to are in
[`benchmarks/README.md`](../../benchmarks/README.md). The harness needs no
MongoDB or LLM keys.
