# FortKnoxx MCP Server, SIE Guardrails, and Adversarial Triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete `apps/mcp-server` with `stdio` + HTTP/SSE transports, add SIE SSRF/target/authority guardrails in `backend/`, and add Cloudflare-style adversarial verification + per-scan coverage ledger to `FortKnoxx`.

**Architecture:** `backend/services/target_guard.py` validates target URLs and registered `repo_id` ownership before DAST/runtime scans; `backend/engines/triage/adversarial_verifier.py` runs a clean-context disproof pass on `true_positive` / high-severity findings; `backend/services/coverage_ledger.py` records scan completeness (`COMPLETE` vs `PARTIAL`) and OWASP coverage; `backend/api/routes/` exposes the missing REST endpoints; `apps/mcp-server/` wraps all endpoints as MCP tools and resources over `stdio` and Streamable HTTP/SSE.

**Tech Stack:** Python 3.11+, FastAPI, Motor (MongoDB), Pydantic v2, `mcp>=1.0.0`, `httpx`, `pytest`, `ruff`.

**Spec:** `docs/superpowers/specs/2026-11-27-mcp-guardrails-adversarial-triage-design.md`

## Global Constraints
- Python 3.11+, type hints, `async`/`await` for I/O, `ruff` + `pytest` clean.
- Never allow MCP tools to scan arbitrary unregistered URLs or internal/metadata IPs (`169.254.0.0/16`, `127.0.0.0/8`, `::1`, RFC1918 unless explicitly allowlisted).
- Never expose `suppress_finding` to MCP agents; AI agents cannot dismiss findings or bypass deterministic `policy_check` gates.
- Never report a `PARTIAL` scan (failed or skipped scanners) as clean in `policy_check` or `coverage_ledger`.
- Adversarial verification must run with a clean prompt (no prior LLM reasoning passed in) and cache verdicts in `triage_cache`.

## Review Focus
- **DNS rebinding / dual-stack SSRF:** `validate_target_url` must inspect all resolved IPv4 and IPv6 addresses from `socket.getaddrinfo`, rejecting if *any* resolved IP is private/loopback/link-local/metadata.
- **Partial scan gate bypass:** `policy_check` must fail closed (`passed=False`) when `scan_completeness == "PARTIAL"` and `require_all_scanners` is enabled, even if `critical_count == 0`.
- **Adversarial verifier resilience:** If the LLM orchestrator is `None` or returns malformed JSON, `adversarial_verify_findings` must preserve the finding with `adversarial_verdict="needs_validation"` rather than crashing or dropping findings.
- **Single-finding 404 & authorization:** `GET /api/vulnerabilities/by-id/{vulnerability_id}` must return HTTP 404 (not 500) when missing, and `POST /api/scans/{repo_id}/dast` must reject unregistered `repo_id`s with 404 and SSRF URLs with 400.
- **MCP HTTP transport startup & PAT isolation:** `fortknoxx-mcp --transport http` must bind cleanly and forward per-request/configured PAT without leaking tokens in logs.

---

### Task 1: SIE Target & SSRF Guard (`backend/services/target_guard.py`)

**Files:**
- Create: `backend/services/target_guard.py`
- Test: `backend/tests/test_target_guard.py`

**Interfaces:**
- Produces:
  - `class TargetGuardError(ValueError)`
  - `def validate_target_url(url: str, *, allow_private: bool = False, allowed_hosts: set[str] | None = None, resolver=None) -> str`
  - `async def verify_registered_dast_target(db, repo_id: str, target_url: str | None = None, *, allow_private: bool = False) -> tuple[dict, str]`

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_target_guard.py`:
  - `test_blocks_non_http_schemes` (`file:///etc/passwd`, `gopher://127.0.0.1`)
  - `test_blocks_metadata_and_loopback_ips` (`http://169.254.169.254/latest/meta-data`, `http://127.0.0.1:8000`, `http://[::1]:8000`)
  - `test_blocks_rfc1918_by_default_and_allows_when_opted_in` (`http://10.0.0.5/api`, `http://192.168.1.10`)
  - `test_blocks_dns_resolving_to_private_ip` (mock `resolver` returning `169.254.169.254` for `evil.example.com`)
  - `test_allows_public_https_url` (mock `resolver` returning `93.184.216.34`)
  - `test_verify_registered_dast_target_requires_known_repo_and_matching_host`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_target_guard.py -v`
- [ ] **Step 3: Implement `backend/services/target_guard.py`**
  - Parse URL with `urllib.parse.urlparse`, enforce `http`/`https`, resolve host via `resolver or socket.getaddrinfo`, check `ipaddress.ip_address` against `is_loopback`, `is_link_local`, `is_private`, `is_multicast`, `is_reserved`, `is_unspecified`.
  - `verify_registered_dast_target` looks up `repo_id` in `db.repositories`, extracts registered `target_url` / `url`, verifies host match if `target_url` override is supplied, and runs `validate_target_url`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_target_guard.py -v`

---

### Task 2: Cloudflare Separation Rule (`backend/engines/triage/adversarial_verifier.py`)

**Files:**
- Create: `backend/engines/triage/adversarial_verifier.py`
- Modify: `backend/engines/triage/pipeline.py`
- Test: `backend/tests/test_adversarial_verifier.py`

**Interfaces:**
- Consumes: `triage_findings` output in `backend/engines/triage/pipeline.py`
- Produces:
  - `async def adversarial_verify_findings(findings: list[dict], *, db=None, orchestrator=None, provider: str = "anthropic", model: str | None = None) -> list[dict]`
  - Annotates each candidate finding with `f["adversarial_triage"] = {"verdict": "verified"|"disproved"|"needs_validation", "confidence": float, "reason": str, "cached": bool}`

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_adversarial_verifier.py`:
  - `test_skips_when_orchestrator_is_none` (marks candidates `needs_validation` without error)
  - `test_verifies_only_true_positive_or_high_critical_candidates`
  - `test_separation_rule_prompt_excludes_prior_triage_reasoning` (asserts prompt sent to orchestrator does not contain `triage["reason"]`)
  - `test_disproved_finding_is_kept_and_annotated_not_deleted`
  - `test_caches_verdict_in_db_triage_cache`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_adversarial_verifier.py -v`
- [ ] **Step 3: Implement `adversarial_verifier.py` and wire into `pipeline.py`**
  - Clean-context prompt asking the verifier to *disprove* the finding across 4 trust-boundary checks.
  - Wire into `run_triage(...)` in `backend/engines/triage/pipeline.py` right after `triage_findings`, adding `adversarial_verified`, `adversarial_disproved` counts to `meta`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_adversarial_verifier.py backend/tests/test_triage.py -v`

---

### Task 3: Per-Scan Coverage Ledger (`backend/services/coverage_ledger.py`)

**Files:**
- Create: `backend/services/coverage_ledger.py`
- Test: `backend/tests/test_coverage_ledger.py`

**Interfaces:**
- Produces:
  - `def build_coverage_ledger(*, scan_id: str, repo_id: str, tier: str, scanner_runs: list[dict], findings: list[dict], triage_meta: dict | None = None) -> dict[str, Any]`

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_coverage_ledger.py`:
  - `test_complete_when_all_scanners_succeed` (`scan_completeness == "COMPLETE"`, `scanners_failed_or_skipped == []`)
  - `test_partial_when_any_scanner_fails_or_times_out` (`scan_completeness == "PARTIAL"`, failed scanner listed with error/status)
  - `test_aggregates_owasp_categories_and_triage_summaries`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_coverage_ledger.py -v`
- [ ] **Step 3: Implement `backend/services/coverage_ledger.py`**
- [ ] **Step 4: Run tests to verify pass**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_coverage_ledger.py -v`

---

### Task 4: Backend API Routes for MCP & Guarded DAST (`backend/api/routes/`)

**Files:**
- Modify: `backend/api/routes/findings.py` (add `GET /vulnerabilities/by-id/{vulnerability_id}`)
- Modify: `backend/api/routes/scans.py` (add `GET /scans/detail/{scan_id}/coverage`, `GET /policies/active`, `POST /scans/{repo_id}/dast` using `target_guard`)
- Test: `backend/tests/api/test_mcp_routes.py`

**Interfaces:**
- Consumes: `verify_registered_dast_target` from Task 1, `build_coverage_ledger` from Task 3
- Produces:
  - `GET /api/vulnerabilities/by-id/{vulnerability_id}`
  - `GET /api/scans/detail/{scan_id}/coverage`
  - `GET /api/policies/active`
  - `POST /api/scans/{repo_id}/dast`

- [ ] **Step 1: Write the failing tests** in `backend/tests/api/test_mcp_routes.py` (using FastAPI `TestClient` / `httpx.AsyncClient` with mocked `deps.get_db`):
  - `test_get_vulnerability_by_id_returns_finding_and_404_when_missing`
  - `test_get_scan_coverage_returns_ledger_or_synthesizes_from_scan`
  - `test_get_active_policies_returns_deterministic_thresholds`
  - `test_dast_scan_blocks_ssrf_and_unregistered_repo`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/api/test_mcp_routes.py -v`
- [ ] **Step 3: Implement routes in `findings.py` and `scans.py`**
- [ ] **Step 4: Run tests to verify pass**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/api/test_mcp_routes.py -v`

---

### Task 5: Complete `apps/mcp-server` (Tools, Resources, HTTP Transport)

**Files:**
- Modify: `apps/mcp-server/src/fortknoxx_mcp/api_client.py`
- Modify: `apps/mcp-server/src/fortknoxx_mcp/server.py`
- Modify: `apps/mcp-server/src/fortknoxx_mcp/cli.py`
- Test: `apps/mcp-server/tests/test_mcp_tools.py`

**Interfaces:**
- Consumes: Backend REST endpoints from Task 4 + existing `/api/autofix`, `/api/scans/{repo_id}`, `/api/stats/{repo_id}`
- Produces:
  - Tools: `fortknoxx.scan_repo`, `fortknoxx.scan_dast`, `fortknoxx.get_findings`, `fortknoxx.get_finding_detail`, `fortknoxx.suggest_fix`, `fortknoxx.policy_check`, `fortknoxx.get_coverage_ledger`, `fortknoxx.repo_stats`
  - Resources: `fortknoxx://policies/active`, `fortknoxx://repos/{id}/latest-scan`, `fortknoxx://scans/{id}/coverage`
  - Transports: `stdio` and `http` (`--transport http --host ... --port ...`)

- [ ] **Step 1: Write the failing tests** in `apps/mcp-server/tests/test_mcp_tools.py`:
  - `test_list_tools_exposes_all_8_tools_and_excludes_suppress_finding`
  - `test_get_finding_detail_calls_by_id_endpoint`
  - `test_suggest_fix_prefers_autofix_unified_diff`
  - `test_policy_check_fails_closed_on_partial_scan_and_critical_findings`
  - `test_scan_dast_and_get_coverage_ledger`
  - `test_cli_parses_http_transport_flags`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `PYTHONPATH=apps/mcp-server/src /Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest apps/mcp-server/tests/ -v`
- [ ] **Step 3: Implement `api_client.py`, `server.py`, and `cli.py`**
- [ ] **Step 4: Run all tests & linter**
  - Run: `/Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest backend/tests/test_target_guard.py backend/tests/test_adversarial_verifier.py backend/tests/test_coverage_ledger.py backend/tests/api/test_mcp_routes.py && PYTHONPATH=apps/mcp-server/src /Users/sharajrewoo/DemoReposQA/FortKnoxx/backend/venv/bin/pytest apps/mcp-server/tests/ -v`
