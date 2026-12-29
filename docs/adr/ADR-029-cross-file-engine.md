# ADR-029: Cross-file analysis with Opengrep

- **Status:** Proposed
- **Date:** 2026-12-28
- **Deciders:** maintainers
- **Tags:** backend, scanning, dependency

## Context

FortKnoxx follows request data across files only for Java servlets. Semgrep
follows it inside one file, so a Spring, Flask, Django, FastAPI, Express or
NestJS flaw whose input and dangerous call sit in different files is missed.

## Constraints

- The scanned code is attacker-controlled: read it, never build or run it.
- No licence that forbids scanning private code or offering a hosted product.
- Anything not analysed is reported, never shown as clean.

## Options considered

### Option A: Opengrep interfile taint with our own rules

A single program (LGPL-2.1), no build step, JSON output with the path.
Cross-file support is weeks old and we write the rules.

### Option B: Joern

Apache-2.0, needs a JVM and about 1.8 GB, thin bundled queries.

### Option C: CodeQL

The strongest queries, but private and hosted use needs a paid GitHub licence.
It stays an off-by-default scanner.

### Option D: Do nothing

Cross-file flaws stay invisible outside Java servlets.

## Trade-offs

| Dimension      | Opengrep            | Joern             | CodeQL        | Nothing |
| -------------- | ------------------- | ----------------- | ------------- | ------- |
| Build needed   | No                  | No (source)       | For some      | No      |
| Licence        | LGPL-2.1            | Apache-2.0        | Restricted    | None    |
| Size           | about 170 MB        | about 1.8 GB, JVM | large         | 0       |
| Rules          | ours to write       | ours to write     | provided      | None    |
| Reversibility  | a scanner to remove | same              | same          | n/a     |

## Reversibility

Two-way door: one scanner behind one setting, with its own rules folder and no
stored data other than optional fields on findings.

## Decision

Run Opengrep 2.2.0 as a separate program with the rules in
`backend/rules/crossfile`, experimental and off by default.

## Consequences

The release binary is pinned by SHA-256 in
`backend/docker/install-scanner-binaries.sh`; a new version needs a new digest
and a re-run of `backend/tests/cross_file`.

What we learned by running it (2.2.0 on macOS):

- Without `--project-root .` a checkout inside a git repository is analysed as
  that repository, and nothing is reported, with no error.
- Only `--interfile-timeout` bounds the cross-file search; `--timeout` does not.
- The engine needs a `.config` folder in its HOME (`utils/scanner_home.py`).
- A flow from a `.js` file into a `.ts` file is missed without any message.
- Files a root `tsconfig.json` excludes are left out of the graph. The scan says
  how many, so such repositories end as partial.
- Files over 1 MB, minified files and symlinks are passed over silently; the
  count of passed-over files is shown.
- The search stops 5 calls deep and says which rules hit that.

Checked on Linux (arm64) with the real engine inside bubblewrap on 2026-12-28, in
a test image; the complete backend image has not been built with it. Accuracy on real applications is not established: the rules have only
been measured on synthetic suites and our own fixtures.

## Measurements (2026-12-28)

Without the Semgrep registry rules (`FORTKNOXX_SEMGREP_REGISTRY=0`), so these
are not comparable with `docs/benchmarks/latest.md`. A: today's product. B: A
plus our rules with `--taint-intrafile`. C: A plus the same rules across files.

| OWASP Benchmark (servlets) | TP | FP | Recall | FP rate | Youden |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 749 | 70 | 0.529 | 0.053 | 0.476 |
| B | 773 | 70 | 0.546 | 0.053 | 0.493 |
| C | 777 | 76 | 0.549 | 0.057 | 0.492 |

- On OWASP the gain comes from the new rules, not from following files: C adds
  4 true and 6 false positives over B. No finding of A was lost.
- Five of those 6 are findings the Java verifier refuted and the dispute rule
  kept with a note. All five are false by the benchmark's labels. Revisit that
  rule before this scanner is promoted.
- On our own fixtures (23 flaws, most across files): A finds 4, B finds 4,
  C finds 23; false positives are 6 in all three, none added. The rules were
  written against these fixtures, so this shows they work, not how accurate
  they are.

## Follow-ups

- [x] Run the contract test on Linux, under bubblewrap.
- [ ] Build the complete backend image (the last try ran out of disk after the
      scanners were installed).
- [ ] Measure on a set of real cross-file CVEs chosen by someone who writes no
      rules, then decide whether the scanner becomes supported or is removed.
- [ ] Before shipping the image: include the LGPL text and offer the source.
