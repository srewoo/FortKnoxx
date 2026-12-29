# ADR-028: A test report that says only what the scan recorded

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** FortKnoxx maintainers
- **Tags:** backend, frontend, security, reporting

## Context

The existing exports list findings. None of them says who asked for the test,
on what authority, which checks ran, which did not, or what a finding rests
on. A reader takes a short list as a clean result. The agent run also stores a
model-written summary, which must never be mistaken for a result.

## Constraints

- A fact the scan did not store is printed as "not recorded". It is never
  filled in from the repository's settings of today.
- No row may read "passed" or "secure". The best result is "Tested, nothing
  found", with the number of decided test cases beside it.
- Everything printed can have been written by the tested application, the
  scanned repository or a tool.
- No new dependency in this step.

## Options

1. **Do nothing.** Keep the finding lists. Readers keep over-reading them.
2. **Extend the PDF summary** (`reporting/pdf_report.py`). A second layout
   with no engagement or coverage, and escaping that is hard to prove.
3. **One document model, rendered to JSON and HTML** (chosen). The document is
   built from stored records only and is the single source for every format.
4. **Add WeasyPrint for PDF now.** A new dependency with native libraries and
   three fetch-related CVEs to configure against; deferred.

## Decision

- **Capture at the start.** Every start route writes `scan.engagement` once:
  who asked, target and environment label, proof of control, approvals, which
  test users (never their login details), scope and options. A scan without it
  is reported as "engagement not recorded" and cannot be signed.
- **Document.** `reporting/test_report/` builds a frozen pydantic document:
  header, summary, engagement, method, coverage, findings, dismissed, residue,
  limitations, sign-off. No model call writes any of it, and the agent's
  narrative is not included.
- **Finding class from evidence.** `proven` needs a stored control exchange
  and an attack exchange. A confirmed label without them is `observed`, or
  `needs_review` when there is no exchange at all. Tool findings are
  `tool_reported`; a code scan's are `static`.
- **Coverage from records.** One row per check the scan recorded. "Tested,
  nothing found" needs decided test cases and a target that kept answering. A
  quiet tool reads "ran and reported nothing; what it sent is not recorded". A
  code scan always carries the row "Running application: not tested".
- **Redaction and escaping.** `utils/redact_text.py` works on text (stored
  bodies are cut and often not valid JSON). The HTML is one file with no
  script and no link, autoescaped, with invisible and direction-changing
  characters made visible, and its own content policy.
- **Draft and signed.** A draft is rebuilt on demand. Signing makes a new
  version whose HTML bytes and hashes are stored and never change. `void`
  erases the content and keeps the hashes.
- **Storage** under the repository (`test_reports`), so a signed report
  outlives its scan. Deleting a scan removes its drafts only.
- **Title.** Every cover says "This is not a penetration test."
- **Tier:** experimental (`test_report`), off by default, until the
  standard-mapped coverage exists. Capture of `scan.engagement` is always on:
  it cannot be added to a scan afterwards.

### Owner decisions, taken on the cautious side

| Question | Taken |
|---|---|
| "Penetration test" in the title | Never in this version |
| May the person who started the scan sign | No (ADR-020's rule for "the same person") |
| Reviewer identity | Self-asserted, and the report says so |
| Signed report after its scan is deleted | Kept |
| Sign without a PDF | Yes, when none can be made: the stored HTML is the signed artefact |
| Tier | Experimental, not "supported" as the design proposed |

## Consequences

- Most rows of a report read "Not tested". That is correct.
- A canary or tool finding that the product lists as confirmed is not printed
  as proven. It is the honest label and may look like a regression.
- Pattern redaction can miss personal data; the report says so.
- A database administrator can still alter a signed report; the hash in the
  footer lets a holder of a copy notice.

## Extension, 2026-12-28: PDF

WeasyPrint 70 prints the same template as the HTML. The finding text it prints
is written by attackers, so:

- It runs as `python -I pdf_worker.py` through the scanner launcher (ADR-019):
  no server secrets, no network where bubblewrap is present, only its own two
  files. A time, memory, input-size and output-size limit, two at once.
- Its URL fetcher refuses every URL, `data:` and `file:` included, and ends the
  render. The template needs none. No stylesheet, attachment or metadata
  argument is passed, since those bypass the fetcher. The image has no
  Ghostscript.
- Signing stores the PDF. Where it cannot be made, signing still succeeds and
  records why: the HTML stays the signed artefact, and a missing library must
  cost only the PDF. The design would have refused the signature; rejected.
- Rendering is in the request, as the design recommends. A queue is due if
  real reports pass about a minute.

Rejected: reportlab (a second layout) and headless Chromium (runs script over
attacker text, hundreds of MB).

## Not built yet

- Coverage mapped to WSTG and the OWASP API Top 10; tool versions; first and
  last request times; request bodies in evidence chains; ZAP's own exchange.
- The per-test execution record (`scan_execution`): coverage reads the scan's
  stored summaries instead.
- Engagement for runner jobs and ingested scans.

## Reversibility

Two-way. The feature is behind a flag, adds one collection and one field on
the scan, and changes no existing export.
