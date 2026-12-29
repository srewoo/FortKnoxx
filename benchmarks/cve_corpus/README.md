# Real-CVE corpus

The other FortKnoxx benchmarks use synthetic suites that the rules were written
against. This one asks a different question: of real vulnerabilities that were
publicly fixed in open-source projects, how many does the static scanner report?

```bash
cd <repository root>
backend/venv/bin/python -m benchmarks.cve_corpus.verify --cache <dir>   # check the manifest
backend/venv/bin/python -m benchmarks.cve_corpus.run --cache <dir>      # measure
```

It needs network access (GitHub over HTTPS, the Semgrep rule registry and, for
Go, the public module proxy), git, Semgrep, Bandit, Go and gosec, more than an
hour, and about 20 GB of free disk: the repositories take 3 GB and the Go module
and build cache under `<cache>/gocache` grows to about 12 GB. With less, run Go
first, delete that folder, run the other languages and `combine` the two. Results are saved after every entry and go to
`benchmarks/results/cve_corpus/<timestamp>/` (not committed) and record tool
versions, the manifest revision and which FortKnoxx code was measured: the git
commit, whether the tree was dirty, and `scanner_code`, a hash of the custom
rules, the triage code, the Semgrep configuration and the harness pipeline, and
`scorer_code`, a hash of this folder's Python files. The exit code is 2 if any
run failed.

To add up runs made separately (one language at a time, or a rerun of entries
whose scan failed):

```bash
backend/venv/bin/python -m benchmarks.cve_corpus.combine <run dir>... --output <dir>
```

The runs must share the manifest revision, the Semgrep rule packs, the tool
versions, the git commit and dirty flag, `scanner_code` and `scorer_code`. They
are taken in the order they ran, whatever order they are listed in. A later run
can only fill in a commit (vulnerable or fixed) that has no figure yet, so
rerunning until a flaw is found cannot raise one. A run made between the parts of
an already combined result is refused if they share an entry: combine the
original runs instead. The first baseline records no `scorer_code`, so it cannot
be combined with newer runs.

## What is measured

Each entry is scanned at the vulnerable commit and at the fix commit.

| Figure | Meaning |
| --- | --- |
| Detected in the flaw's lines | A finding of a matching CWE family overlaps the flawed lines. This is the recall figure. |
| Same file (lenient) | A matching finding anywhere in the flawed file. It credits findings that may be about something else. |
| Still reported at the fix | Of the detected entries, those still reported on the same lines after the fix: a likely false alarm. |
| Failed runs | A tool was missing or crashed, or did not fully analyse the flawed file. These are never counted as misses. |

"Did not fully analyse" covers any Semgrep error on the flawed file (a partial
parse included), a file Semgrep or Bandit skipped (their ignore rules, the
scanned repository's own `.semgrepignore` or `.bandit`, size limits), a Go file
gosec does not compile (tests, other platforms, cgo, any folder with `vendor` in
its name) or whose package does not load, a Java file the dataflow detector never
reads (over 512 KB, or under a `build`, `target`, `out` or `vendor` folder, which
includes the folders above `--cache`), and a crash of that detector on the file. A real
scan skips the same files, so for such an entry the product would report nothing;
it is listed as a failed run so that it cannot pass as a measured miss.

Not detected: the Java dataflow detector dying on, or leaving out, a *different*
file, such as a caller of the flawed one.

`semgrep` is raw Semgrep with the production rule set. `fortknoxx` is what
`benchmarks/harness` calls fortknoxx: Semgrep, plus Bandit (Python) or gosec
(Go), then the dataflow verifier and the Java dataflow detector.

## What it does not measure

- **Not precision.** Other findings in these repositories are not judged.
- **Not the whole product.** A real scan also runs other scanners (dependencies,
  secrets, njsscan and so on). None of them is run here.
- **Not a representative sample.** Selection is biased toward flaws with a clear
  fix in one or a few lines of one file, in repositories small enough to scan.
  Flaws spread over several files or designs are harder, so real recall on
  arbitrary code is likely lower.
- **Small numbers.** With 13 to 16 entries per language one entry is 6 to 8
  points. Do not read small differences as progress.
- Semgrep's registry rules change over time, so two runs can differ with no
  change in FortKnoxx. Only the pack names are recorded.

## First baseline (25 December 2026)

Manifest `5350c454c37e`, Semgrep 1.160.0, Bandit 1.9.4, gosec v2.31.0, Go 1.27.3.
Raw per-entry results, with the hash of the code measured, are in
[`baseline.json`](baseline.json).

| Language | fortknoxx detected | raw Semgrep detected | Failed runs (fortknoxx / Semgrep) |
| --- | --- | --- | --- |
| Python | 6/14 (43%) | 2/14 (14%) | 0 / 0 |
| JavaScript and TypeScript | 2/15 (13%) | 2/15 (13%) | 1 / 1 |
| Java | 2/12 (17%) | 2/13 (15%) | 2 / 0 |
| Go | 3/12 (25%) | 1/13 (8%) | 2 / 0 |
| All | 13/53 (25%) | 7/55 (13%) | 5 / 1 |

Counting any matching finding in the flawed file: fortknoxx 14/53 (26%), raw
Semgrep 9/55 (16%). Still reported after the fix: fortknoxx 2 of 12 detected
entries whose fix commit could be checked, raw Semgrep 2 of 7.

The failed runs are one JavaScript file Semgrep timed out on, two Go packages
gosec could not load (the runner builds without cgo) and two Java files the
dataflow detector died on (in one of the two only at the fix commit, so its
detection still counts). A failed fix commit does not remove what was measured at
the vulnerable commit. The figure is for the scanner as it stood before the other
changes made that day, so treat it as a starting point.

The two Java crashes are fixed (2026-12-28). A rerun of only those two entries
scored both, with no failed run: `GHSA-fv42-mx39-6fpw` is found, and not reported on those lines after
the fix, `GHSA-gc2r-ccfh-62v9` is missed. The table and `baseline.json` are
unchanged, because results from different code must not be combined.

## How entries were chosen

Candidates came from the OSV database dumps: GitHub advisories published since
2019 with a single referenced fix commit and one CWE category of interest. A
seeded random sample per language and category was fetched, and kept if the fix
modified one to three non-test source files of that language and the repository
had at most 1500 of them. From those, a person or agent read the diffs and took
the ones where the flawed lines are clear, spreading over categories. No scanner
was run on a candidate before it was accepted. One repository appears once.

Entries the fix description could not be matched to the diff were left out, and
so were flaws whose fix does not touch the flawed file.

## Keeping it honest

These entries are only held-out evidence while nobody writes or tunes a rule
against them. If you change a rule after looking at an entry's result, say so in
the pull request and add fresh entries; do not quote the old figure as unseen.

## Adding an entry

`manifest.yaml` is data kept in one file, so that one hash names the whole
corpus. It is deliberately longer than the 300-line limit that applies to code.


1. Take the advisory id and fix commit from OSV or GitHub's advisory database.
   Never type an id, commit or line number from memory.
2. The vulnerable commit is the fix commit's only parent (`git rev-parse <fix>^`).
3. Read the flawed file at that commit and record the lines that hold the flaw
   (the unsafe sink, or where the missing check belongs), its CWE, and the
   licence you found there. Add `accept_cwes` only for another id that names the
   same flaw, and decide that before running any scanner.
4. Write one line saying what you read, then run `verify`. It checks the commits,
   the changed file and the line numbers; it cannot check your reading.

The repositories are hostile input. The runner fetches with hooks, filters,
submodules and symlinks disabled and never executes anything from them. gosec is
the one tool that needs the Go toolchain to load the code: it runs without cgo,
version-control commands or toolchain downloads (see `gosec_env.py`).
