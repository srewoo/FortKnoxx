# Dashboard — Triage, release gate and exports

## `/repository/:repoId/triage` — Triage

`frontend/src/pages/Triage/`. One page that shows:

* **Release gate** of the latest code scan, exactly as the server computed it
  (`components/gate/GateVerdict.jsx`). The browser computes no verdict: it prints
  the server's `outcome` (`passed`, `failed`, `undecided`), its reasons and the
  first five breaching findings. Loading, a failed read and "no scan yet" never
  read as a pass.
* **Top risk** — the 20 findings with the highest stored `risk_score` across all
  scans of the repository, in the server's order. Findings held for review or
  dismissed are left out by the server.
* **Findings first seen per day** — 7, 30 or 90 days, inline SVG with the numbers
  available as a table. No chart dependency.

Reads from:

```
GET /api/scans/{repo_id}                  code scans, newest first
GET /api/scans/detail/{scan_id}/gate      the release gate
GET /api/trends/top-risk?repo_id=…&limit=20
GET /api/trends/findings?repo_id=…&days=…
```

The same gate component is in the scan header (`/scan/:scanId`) and, as one line,
in the repository header. A live or agent test that passed reads "No blocking
findings from the checks that ran", never the bare word "Passed".

## Export menu (scan header)

`frontend/src/pages/ScanDetail/ExportMenu.jsx`: SARIF, VEX, HTML report, SBOM
(latest for the repository), evidence pack, and "Send to DefectDojo" (asks first
and names the destination). Files are fetched with `axios` as a blob, so a
refusal such as "The scan is still running" is shown as a sentence, and the
server's file name is kept (an unfinished scan's evidence pack ends in
`-INCOMPLETE`).

## Removed

The browser-made "Quality Gate", the dedup card, the Owners tab and the
unreachable code review page (`/repository/:repoId/file`) are gone. Git history
keeps `TriageDashboard.jsx` and `CodeReviewView.jsx`.

## Other screens added with the gate

| Screen | Where | Code |
|---|---|---|
| Left out (held for review, removed) | tab of a scan | `pages/ScanDetail/hidden/` |
| Run (live and agent tests) | tab of a scan | `pages/ScanDetail/live/` |
| Dismissals waiting for a second person | `/reviews` | `pages/Reviews/`, `components/dismissal/` |
| Proof of control, approvals, production run boxes | repository, Live Testing | `pages/RepositoryDetail/LiveTesting/` |
| DefectDojo connection | `/settings/connections` | `pages/SettingsPage/DefectDojoCard.jsx` |
| Proposed fix | an opened finding | `components/fix/` (see `docs/autofix.md`) |

The gate on a code scan links to `#what-ran`, the per-scanner results on the
Findings tab. The Help page (`pages/Help/`) describes all of these for users.
