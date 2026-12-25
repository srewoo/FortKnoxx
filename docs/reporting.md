# Reporting Upgrades

Trend dashboards, owner attribution, EPSS-weighted risk scoring, and an
audit evidence pack export. Pure read-side endpoints — no scanner
work happens here.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/trends/findings?repo_id=<id>&days=30` | Findings introduced per day |
| GET | `/api/trends/top-risk?repo_id=<id>&limit=20` | Top-N findings by risk score |
| GET | `/api/trends/owners?repo_id=<id>` | Findings grouped by `owner_email` |
| GET | `/api/reports/evidence-pack?repo_id=<id>&scan_id=<id>` | ZIP export for auditors |

## Risk score (0–100)

One formula: the six-factor contextual score in `services/contextual_risk.py`
(SIE spec §9.4), served by `/api/risk/*`:

```
R = 25% technical severity + 20% exploitability + 15% exposure
  + 15% data sensitivity + 15% business criticality + 10% evidence confidence
```

CVSS, EPSS, CISA KEV and reachability are kept as separate fields in
`risk_factors`; a KEV-listed CVE is floored at 90. EPSS comes from FIRST.org
(`services/epss.py`), cached 24 h per CVE in MongoDB. The older
`severity × reachability × EPSS × asset` formula (`services/risk_score.py`)
was never called in production and was removed on 2026-12-22.

## Owner attribution

`services/blame.py` shells out to `git blame --porcelain -L <line>,<line>`
on the cloned repo. Adds `owner_name`, `owner_email`, `last_modified_unix`
to each finding.

* No SSO/Slack/Auth integration required — email is the identity key.
* Falls back gracefully if git is unavailable or the file/line is missing.

## Evidence pack

`/api/reports/evidence-pack` returns a ZIP with:

* `manifest.json`: repository, how the scan ended (`status`, `status_reasons`),
  `complete`, totals split into open, needs review, false positive, resolved and
  accepted risk, and OWASP Top 10 category counts
* `findings.json`: every finding of the scan with its decision
* `summary.md`: the same for a human, including what ran and the gaps
* `scanner_health.json`: the scanner runs stored on the scan, or, for live, DAST
  and agent scans, the runs in its coverage ledger

A pack is marked INCOMPLETE (summary, `complete: false` in the manifest, and the
file name) when the scan is partial, its coverage ledger is partial, no run was
recorded, or any run did not finish, including an optional tool that was not
installed. Those runs are listed under Gaps. A scan that
failed, was cancelled, timed out or is still running has no pack (409).

The pack claims no compliance with SOC 2, PCI DSS or any other framework:
nothing in FortKnoxx assesses one.

## Tests

```bash
cd backend && venv/bin/python -m pytest tests/test_reporting.py -q
```

8 tests cover: severity/reachability/asset weighting, in-place annotation,
real-git-repo blame attribution, missing-file fallback.
