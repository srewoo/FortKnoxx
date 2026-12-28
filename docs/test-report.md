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
| Read | `GET .../test-reports/{id}?format=json` or `html` | `report:view` |
| Sign | `POST .../test-reports/{id}/sign-off` | `report:sign` |
| Withdraw | `POST .../test-reports/{id}/void` `{reason}` | `report:sign` |

In the application: Scan Results, then **Test report**.

- A scan that has not ended, and a pull-request scan, get 409.
- `format=pdf` answers 503: this build renders HTML and JSON. Print the HTML.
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

## Limits

No PDF. Coverage is per check, not mapped to WSTG or the OWASP API Top 10.
Tool versions and request times are not recorded. Evidence chains hold no
request body. Redaction is pattern-based and can miss personal data.
