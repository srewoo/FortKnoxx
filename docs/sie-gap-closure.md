# SIE gap closure

Implements the nine gaps between FortKnoxx and the Security Intelligence
Engine spec (`DevRepoCallAi/security-intelligence-platform-architecture.md`).

## Behaviour changes to know before deploying

| Change | Effect |
| --- | --- |
| Core scanners (Semgrep, Gitleaks, Trivy, Checkov, Bandit, TruffleHog, Grype) now report crashes and missing binaries | A scan where one of them errors ends **`partial`**, not `completed`. Previously these errors were swallowed and the scan looked clean. |
| Scan statuses are canonical: `queued → running → normalizing → completed / partial / failed / cancelled / timed_out` | Old documents (`scanning`, `timeout`, `completed_with_warnings`, `pending`) are mapped when read. `repositories.scan_status` still uses `scanning` while a scan runs. |
| Production verify/DAST needs a **stored approval** | `authorization_id` used to accept any string. A repository whose DAST target is registered as `production` now needs an approval for every verify/DAST call, whatever environment the client claims. |
| Checkov multi-framework output is parsed | Repos with e.g. Terraform + Dockerfiles previously produced zero Checkov findings. |
| A required scanner that is switched off in settings counts as not run | A category or pull request scan that requires it ends **`partial`** and fails the gate, and the gate says it was disabled. A default repository scan is different: switching off Semgrep or Gitleaks removes it from what the scan requires. |
| No security score when it cannot be backed | A scan that did not run something it requires has no security score. So does a scan with nothing required (both Semgrep and Gitleaks off) in which any tool failed. |
| `/health` no longer echoes database exception text | It returns `"database": "disconnected"`; details go to the log. |
| MCP `policy_check` relays the server gate | Verdict now includes triage status, KEV and profile policy. |

## Configuration

| Env var | Purpose |
| --- | --- |
| `FORTKNOXX_APPROVER_TOKEN_IDS` | Comma-separated 12-char token handles (from `GET /api/auth/me`) allowed to create/revoke approvals. **Unset = nobody can approve**, so production actions and risk acceptance stay closed. |
| `FORTKNOXX_JOB_SIGNING_KEY` / `FORTKNOXX_JOB_SIGNING_KEY_FILE` | Base64 raw Ed25519 private key for runner job envelopes. If unset, one is generated into `backend/.fortknoxx_job_signing_key` (0600, git-ignored). Use a secrets manager in production and keep it stable: runners pin the public key. |

## 1. Approvals — `POST/GET /api/approvals`, `POST /api/approvals/{id}/revoke`

Scope = repository + environment + actions (`verify`, `dast`, `accept_risk`),
reason, TTL ≤ 7 days. Revocation is a timestamp; approvals are never deleted.
Register a target's environment with
`PUT /api/repositories/{id}/dast-target {"environment": "production", ...}`.

## 2. Triage — `GET /api/findings`, `PATCH /api/findings/{id}`, `GET /api/findings/{id}/history`

States: `new, open, needs_triage, confirmed, remediation, resolved,
false_positive, accepted_risk, expiry_review` with enforced transitions.
`accepted_risk` needs owner, reason, `expires_at` ≤ 365 days, and an
`accept_risk` approval. An acceptance past its expiry is treated as
`expiry_review` immediately; an hourly sweep also rewrites the stored status.
There is deliberately **no MCP tool** for triage: agents cannot dismiss findings.

## 3. Scan state machine and release gate — `GET /api/scans/detail/{id}/gate`

`services/scan_state.py` derives the terminal state from per-scanner outcomes.
The gate (`services/release_gate.py`) fails on: a non-`completed` scan, any
non-exempt finding at a fail-on severity, or any non-exempt CISA KEV finding.
Exempt = false positive, resolved, or unexpired accepted risk.

## 4. Runner jobs — `POST /api/scans/{repo_id}/runner-job`

Creates a scan + job with required scanners/capabilities, network zone and
data-handling mode. Claims match runner capabilities, respect
`max_concurrent_jobs`, and return an **Ed25519-signed envelope**. The runner
(`apps/local-runner`) pins the public key at enrollment (or via
`RunnerConfig.pinned_public_key`) and refuses unsigned, forged, expired,
other-runner, other-zone or unsupported-scanner jobs.

## 5. Profiles — `GET /api/policies`, `POST /api/scans/{repo_id}?profile=quick|standard|comprehensive`

Defined in `backend/rules/profiles/scan_profiles.yml` (change by PR, not API).
A profile sets tier, required scanners, time limit and gate policy.
`?categories=secrets,dependencies,iac,container,sast` scopes a scan to
scanner categories (used by the MCP category tools).

## 6. Contextual risk — `PUT /api/repositories/{id}/risk-context`, `POST /api/scans/detail/{id}/prioritize`

Six factors per spec §9.4 (severity 25, exploitability 20, exposure 15, data
sensitivity 15, business criticality 15, evidence confidence 10). KEV findings
are floored at 90. CVSS/EPSS/KEV/reachability are kept as separate source
fields in `risk_factors`. Trivy findings now store `cve_id` (previously
dropped, so EPSS could never run on them).

## 7. MCP

New tools: `scan_repository`, `scan_secrets`, `scan_dependencies`, `scan_iac`,
`scan_container`, `get_scan_status`, `search_findings`, `explain_finding`
(deterministic, no model call), `prioritize_findings`,
`generate_security_report`. Resources: `fortknoxx://assets`,
`fortknoxx://policies`, templates for asset metadata, scan summary and scan
findings. Prompts: `security_review_merge_request`, `investigate_vulnerability`,
`review_dependency_risk`, `generate_security_regression_tests`.
`GET /api/assets` serves repositories without tokens or URL credentials.

## 8. Ops

`GET /api/live` (liveness), `GET /api/ready` (503 when the database is
unreachable or startup is unfinished), and every route under `/api/v1/...` as
an alias of `/api/...`.

## 9. Scanners

KICS (`enable_kics`) and Kubescape (`enable_kubescape`, local manifests only)
are off by default and need their binaries. `enable_agent_skill_scanner` (on by
default) runs the built-in SKILL.md / `mcp.json` rules and adds Cisco
`skill-scanner` (static analyzers only, no LLM upload) when it is installed.

## Known limits

* Scanners other than the seven core ones still swallow their own errors, so
  their crashes are not yet visible in scan status.
* There is no per-asset permission model or multi-tenancy; any authenticated
  token can read every asset. Approver role is the only distinction.
* `security-gate.sh` still evaluates ledger + findings locally; CI should
  move to `GET /api/v1/scans/detail/{id}/gate`.
