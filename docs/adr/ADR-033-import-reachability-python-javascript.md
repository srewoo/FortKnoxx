# ADR-033: Say whether Python and npm dependencies are imported, without ever hiding a finding

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, frontend, triage, supply-chain

## Context

Only Go dependency findings get an answer to "does this code use the
vulnerable part?" (govulncheck, `engines/triage/reachability.py`). Python and
npm findings all look alike, so a vulnerable package the code plainly imports
ranks the same as one nothing mentions.

## Constraints

- No new dependency. The tool set has Python's `ast` and no JavaScript parser.
- A wrong "not used" is the dangerous mistake: it must not be possible for
  this analysis to hide, demote or re-rate a finding.
- A PyPI package name is not the name that `import` uses, and nothing in a
  lock file says what it is.
- Scanned code is untrusted: it is parsed, never imported or run.

## Options

1. **Do nothing.** No ordering signal for two of the three largest ecosystems.
2. **Import-level analysis with three answers** (chosen): `reachable`,
   `not_found`, `unknown`.
3. **A call graph** (Opengrep, CodeQL, a JavaScript parser). Better answers;
   each needs a new dependency that has not been approved.
4. **Demote what is not imported**, as the Go path does for "not called".
   Rejected: an import search is far weaker evidence than govulncheck's.

## Decision

`engines/triage/reach/` answers every Python and npm dependency finding:

| Answer | Means | Effect |
|---|---|---|
| `reachable`, basis `symbol` | the advisory names functions and the code uses one outside test code | sets `reachable: true`, the same claim the Go path makes |
| `reachable`, basis `import` | the package is imported outside test code; which functions are used was not analysed | shown, and used for ordering |
| `not_found` | no import was found in the scanned code, all files were read, and nothing loads modules by a name worked out at run time | shown with "this is not proof of safety", and used for ordering |
| `unknown` | anything else, with the reason | shown |

`reachable` is never set to `false`. Severity, tier, review hints and the
release gate do not read the new `reachability` field. Only
`services/contextual_risk.py` does, for the ordering number.

`unknown` is the answer when: the module name of a PyPI package is a guess; a
file could not be parsed or is over 2 MB; the repository is over 20,000 files;
any non-test file imports by a computed name (`importlib.import_module(x)`,
`require(x)`, `import(x)`); the package name appears as a string (frameworks
and build tools load by name); the package is not one the project declares
itself (another package pulled it in); an npm package ships a command; a
parent of a namespace package is imported (`from google import cloud`); the
advisory names functions and the package is imported but no use was seen; or
an npm advisory names functions.

Module names come from, in order: `*.dist-info/top_level.txt` inside the
checkout, the modules an OSV advisory names, and a hand-kept table in
`names.py`. A name guessed from the package name can prove an import and can
never support `not_found`.

JavaScript and TypeScript are read with patterns. Type-only imports and
`.d.ts` files do not count as use. `node_modules`, build output and minified
files are not read.

Named functions come from `ecosystem_specific.imports` of OSV records
(6 of 27,453 PyPI records in December 2026; none for npm), so `basis: symbol`
is rare today.

On by default, like the Go path. `FORTKNOXX_REACHABILITY=0` switches off both;
`FORTKNOXX_IMPORT_REACHABILITY=0` switches off only this one. It runs in the
same step, so a scan that ended early skips it. Each language's result is in
`scan.review_stats.reachability`.

## Trade-offs

- Many answers are `unknown`. On 36 real projects (1,371 declared
  dependencies) it was 498, against 636 `reachable` and 237 `not_found`. The
  largest single cause (175) was a PyPI package missing from the table.
- One `require(variable)` anywhere outside tests turns every would-be
  `not_found` of that language into `unknown`.
- A command-line tool used only from `scripts`, with a yarn or pnpm lock file
  (which do not record commands), is answered `not_found`. The text says
  command-line use is not seen.
- The JavaScript patterns can take an import inside a block comment or a
  string for a real one.

## Reversibility

Two-way door. The switch removes the step; the field is additive and nothing
depends on it for a decision.

## Not covered

- Which functions of an imported package are called, for JavaScript at all and
  for Python beyond the few advisories that name them.
- Whether a package that pulls in a vulnerable one uses the vulnerable part.
- Java, Ruby, PHP, Rust and .NET.
- VEX, SARIF and the PDF report do not carry the new field.
