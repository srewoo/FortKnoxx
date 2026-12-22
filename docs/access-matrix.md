# Access matrix and the release gate

After a live scan with the access suite, FortKnoxx stores who could reach
what: one cell per endpoint and role.

| Role | Meaning |
| --- | --- |
| `other_user` | a logged-in user asking for someone else's object, or an admin function |
| `anonymous` | no credentials |
| `admin` | the admin test identity |

A cell is `allowed` or `denied`, taken from an observed response. A test that
could not run leaves no cell, so "not tested" is never shown as "denied".

## Use it in CI

1. Run a DAST scan with `enable_access_suite` and two test users.
2. Review it: `GET /api/repositories/{id}/access-matrix`.
3. Approve it as what access *should* be (needs `approval:create`, so not an
   agent token): `POST /api/repositories/{id}/access-matrix/baseline`
   `{"scan_id": "…", "reason": "…"}`. Approvals are audited and kept.
4. In a pull request, pass the diff so only affected routes are re-tested:
   `POST /api/scans/{id}/dast` with `"changed_files": [...]`, `"commit_sha"`.
5. `GET /api/scans/detail/{scan_id}/gate` fails if access widened, naming the
   endpoint, the role and the commit.

Widening = `denied` → `allowed`, or an endpoint missing from the baseline that
outsiders can already use. Narrowing is reported but never fails.

Approving a PR scan updates only the endpoints it tested. Switch the check off
per policy with `fail_on_access_widening: false`. Without an approved
baseline the gate behaves as before.

`changed_files` are matched to routes through source route extraction, so a
change in shared middleware that no route file imports by name is not
narrowed correctly: run the full suite for those.
