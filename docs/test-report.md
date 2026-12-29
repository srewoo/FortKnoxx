# Test report (ADR-028, experimental)

A report of one finished scan: what was asked, what ran, what was and was not
tested, each finding with its evidence, what may be left on the target, and the
limits. It is a record of one automated run. Every cover says "This is not a
penetration test."

Switch it on with `FORTKNOXX_EXPERIMENTAL=test_report`. The record of who asked
for a scan (`scan.engagement`) is written for every scan whether the feature is
on or not, because it cannot be added afterwards.

## Using it

| Step | Call | Needs |
|---|---|---|
| Make a draft | `POST /api/repositories/{repo_id}/test-reports` `{scan_id, evidence: "full" or "minimal"}` | `report:generate` |
| List versions | `GET /api/repositories/{repo_id}/test-reports?scan_id=` | `report:view` |
| Read | `GET .../test-reports/{id}?format=json`, `html` or `pdf` | `report:view` |
| Sign | `POST .../test-reports/{id}/sign-off` | `report:sign` |
| Withdraw | `POST .../test-reports/{id}/void` `{reason}` | `report:sign` |

In the application: Scan Results, then **Test report**.

- A scan that has not ended, and a pull-request scan, get 409.
- `format=pdf` is the same page as the HTML, printed. See below.
- `evidence: "minimal"` leaves out bodies, differences and commands.

## What the words mean

| In the report | Means |
|---|---|
| proven | a baseline, a refused control and a repeated attack were recorded |
| observed | the effect was seen, with no control recorded |
| tool-reported | a tool said so; nothing checked it |
| for review | not proven; a person decides |
| Tested, nothing found (K of T) | K test cases reached a decision and none showed the flaw |
| A tool ran and reported nothing | nothing is known about what it sent |
| Not tested | with the reason |
| not recorded | the scan did not store it; nothing was filled in |

## Signing

Signing makes a new version whose content never changes. It is refused, with
every reason listed, when the engagement was not recorded, the signer started
the scan, a critical or high finding is not marked as reviewed, the run is
incomplete and that was not accepted, or a finding was decided since the draft
was built. An agent token cannot sign. The reviewer's identity is recorded as
stated; it is not verified.

Withdrawing a report erases its content and keeps its hashes.

## PDF

The PDF is made from the same template as the HTML, by WeasyPrint, in a
process of its own. It may fetch nothing and read no file the report names.

It needs the Pango libraries (in the backend image; on a developer machine,
from the system's package manager). Without them only the PDF is unavailable.

A signed version stores the PDF made at signing, and its SHA-256. Where none
could be made, the report is signed all the same, the answer gives the reason
in `pdf_unavailable`, and a PDF is made from the signed HTML when asked. The
response header `X-Report-Pdf` says which of the two a download is.

| Answer | Why |
|---|---|
| 413 | the report's HTML is over 4 MB, or the PDF would be over 25 MB |
| 429 | two PDFs are already being made by this server process |
| 503 | no Pango or WeasyPrint, or the render failed or ran out of time |

| Setting | Default |
|---|---|
| `FORTKNOXX_REPORT_PDF_TIMEOUT_S` | 120 |
| `FORTKNOXX_REPORT_PDF_MAX_MB` | 1024 (memory of the renderer; Linux only) |

### Large reports

Measured on a developer laptop (macOS, WeasyPrint 70.0), findings with full
evidence up to the first 300:

| Findings | HTML | PDF | Time | Peak memory |
|---|---|---|---|---|
| 50 | 0.3 MB | 0.3 MB | 3 s | 120 MB |
| 100 | 0.6 MB | 0.5 MB | 5 s | 160 MB |
| 300 | 1.8 MB | 1.3 MB | 17 s | 340 MB |
| 1000 | 3.2 MB | 2.5 MB | 36 s | 610 MB |
| 2000 (limit lifted) | 4.5 MB | 3.7 MB | 46 s | 910 MB |
| 300, every text at its longest (limit lifted) | 7.7 MB | 3.1 MB | 48 s | 690 MB |

The last two rows are over the 4 MB limit and get 413: download the HTML, or
make a draft with `evidence: "minimal"`. Two renders can run at once, so allow
for twice the memory. The Linux memory limit was not measured.

## Limits

The PDF is not PDF/A or PDF/UA, and DejaVu has no CJK glyphs, so such text
prints as boxes. Coverage is per check, not mapped to WSTG or the OWASP API Top 10.
Tool versions and request times are not recorded. Evidence chains hold no
request body. Redaction is pattern-based and can miss personal data.
