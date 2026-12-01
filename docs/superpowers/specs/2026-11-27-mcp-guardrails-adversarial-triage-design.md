# Design Spec: FortKnoxx MCP Server, SIE Guardrails, and Adversarial Triage

**Date:** 2026-11-27  
**Status:** Proposed (awaiting approval)  
**Scope:** Option B — Complete MCP Server (`apps/mcp-server`), SIE Target/SSRF & Authority Guardrails (`backend/`), and Cloudflare-style Adversarial Separation Rule + Coverage Ledger (`backend/engines/triage/`, `backend/services/`).

---

## 1. Intent & Why

`FortKnoxx` already has a 25+ scanner engine, ML zero-day detection, runtime Business Logic/Auth/LLM probing, `git apply --check` autofix, and a benchmark harness, but:
1. `apps/mcp-server/` is an incomplete `stdio`-only scaffold (4 basic tools, `get_finding` raises `NotImplementedError`, no Streamable HTTP transport, no DAST/coverage tools).
2. Exposing `FortKnoxx` to AI agents over MCP without **target allowlisting, SSRF protection, and AI authority boundaries** creates severe abuse risks (an agent could probe internal networks or suppress critical findings).
3. `backend/engines/triage/llm_triage.py` currently uses a single-pass LLM verdict; adding **Cloudflare's Separation Rule** (adversarial disproof pass) and a machine-readable **Coverage Ledger** turns AI triage into verifiable, auditable evidence.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Complete `apps/mcp-server` with both **stdio** and **Streamable HTTP/SSE** transports backed by real `FortKnoxx` FastAPI endpoints.
- Add missing backend endpoints (`GET /api/vulnerabilities/by-id/{id}`, `GET /api/scans/detail/{scan_id}/coverage`, `GET /api/policies/active`, and guarded DAST trigger).
- Enforce **SSRF & Registered-Target Guardrails** (`backend/services/target_guard.py`) on all DAST/runtime scan requests.
- Enforce **AI Authority Boundaries**: MCP agents cannot directly suppress findings or bypass deterministic release gates (`policy_check`).
- Add an **Adversarial Verifier** (`backend/engines/triage/adversarial_verifier.py`) implementing the Separation Rule, plus a per-scan **Coverage Ledger** (`backend/services/coverage_ledger.py`).

### Non-Goals
- Rewriting `backend/server.py` or migrating MongoDB to PostgreSQL.
- Building a standalone distributed K8s private-runner fleet in this phase (local `stdio` + central HTTP MCP over existing `FortKnoxx` stack is in scope).
- Auto-committing autofix patches to Git repositories (autofix continues to return validated unified diffs only).

### Anti-Goals
- Never allow an MCP tool to scan arbitrary un-registered URLs or internal RFC1918/metadata IPs without explicit allowlist configuration.
- Never report a `PARTIAL` scan (where a scanner crashed or timed out) as clean in `policy_check` or the coverage ledger.

---

## 3. Approaches Considered

- **Option A (MCP + SIE Guardrails First):** Wire MCP and SSRF/authority guardrails now; defer adversarial verification and coverage ledger. *Rejected by user* in favor of shipping the complete intelligence + safety loop together.
- **Option B (Selected — Full Suite):** Deliver the complete MCP server (stdio + Streamable HTTP), SIE target/SSRF/authority guardrails, and Cloudflare-style adversarial verifier + coverage ledger in one cohesive plan.
- **Option C (`stdio`-Only IDE MCP):** Skip Streamable HTTP and DAST MCP tools. *Rejected* because central/team agent access requires HTTP transport and DAST is a core FortKnoxx differentiator.

---

## 4. Architecture & Component Design

### 4.1 Pillar 1: Complete MCP Server (`apps/mcp-server` + `backend/api/routes/`)

**Backend API additions:**
- `GET /api/vulnerabilities/by-id/{vulnerability_id}` in `backend/api/routes/findings.py` — returns a single finding (unblocking `ApiClient.get_finding`).
- `GET /api/scans/detail/{scan_id}/coverage` in `backend/api/routes/scans.py` — returns the scan's `coverage_ledger`.
- `GET /api/policies/active` in `backend/api/routes/settings.py` (or `scans.py`) — returns active fail-on thresholds and policy rules for the tenant.
- `POST /api/scans/{repo_id}/dast` (or guarded `UnifiedScanRequest` validation) — triggers ZAP / Business Logic / Auth DAST only after `target_guard` passes.

**MCP Tools (`apps/mcp-server/src/fortknoxx_mcp/server.py`):**
- `fortknoxx.scan_repo` — trigger repository scan (`repo_id`, `tier=fast|deep|auto`).
- `fortknoxx.scan_dast` — trigger authorized DAST scan against a registered `repo_id` / target URL (enforces `target_guard`).
- `fortknoxx.get_findings` — list findings for `scan_id` with `min_severity` and `verdict` filters.
- `fortknoxx.get_finding_detail` — fetch full finding detail + `validation_gate` + `adversarial_verdict` + `coverage` context.
- `fortknoxx.suggest_fix` — call `POST /api/autofix` to return a `git apply --check`-validated unified diff (falling back to `/api/ai/fix-recommendation` only if no checked-out repo path is available).
- `fortknoxx.policy_check` — deterministic gate check against active policy (`fail_on` severity + `PARTIAL` scan check — incomplete scans fail closed when `require_all_scanners` is set).
- `fortknoxx.get_coverage_ledger` — return `coverage_ledger` for `scan_id`.
- `fortknoxx.repo_stats` — repository security score & severity breakdown.
- *(Note: `suppress_finding` is intentionally **excluded** from MCP; AI agents cannot dismiss findings.)*

**MCP Resources & Transports:**
- Resources: `fortknoxx://policies/active`, `fortknoxx://repos/{id}/latest-scan`, `fortknoxx://scans/{id}/coverage`.
- Transports (`cli.py`): `--transport stdio` (default) and `--transport http --host 127.0.0.1 --port 8080` using MCP SDK Streamable HTTP / SSE with bearer PAT forwarding.

### 4.2 Pillar 2: SIE Guardrails (`backend/services/target_guard.py`)

- **SSRF & Network Guard (`validate_target_url(url, *, allow_private=False)`):**
  - Resolves hostname via `socket.getaddrinfo` before scan start.
  - Blocks loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`), and RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) unless explicitly allowlisted for an internal staging asset.
  - Rejects non-HTTP(S) schemes (`file://`, `gopher://`, etc.).
- **Registered-Target Enforcement:**
  - MCP `scan_dast` and `scan_repo` require a registered `repo_id` (and for DAST, the target URL must match the registered repository/app's configured `target_url` / allowlisted domain).

### 4.3 Pillar 3: Adversarial Separation Rule & Coverage Ledger

- **Adversarial Verifier (`backend/engines/triage/adversarial_verifier.py`):**
  - Runs in `backend/engines/triage/pipeline.py` *after* `llm_triage.triage_findings` on findings marked `true_positive` (or `high`/`critical` severity).
  - Uses a **separate prompt and clean context** (no prior LLM reasoning passed in) instructed to **disprove** the finding by checking: (1) attacker-controlled source, (2) absence of sanitization/validation, (3) reachable entry point, and (4) concrete security outcome.
  - Produces `adversarial_verdict`: `"verified"` | `"disproved"` | `"needs_validation"`, plus `disproof_reason` (cached in `triage_cache` alongside the initial verdict so re-scans remain $0).
  - Never deletes findings; `disproved` findings are down-ranked and flagged for human review, preserving auditability.
- **Coverage Ledger (`backend/services/coverage_ledger.py`):**
  - Built during scan completion in `backend/services/scan_aggregator.py` / `server.py`.
  - Records: `scan_id`, `repo_id`, `tier`, `scan_completeness` (`COMPLETE` vs `PARTIAL`), `scanners_executed` (name, status, duration_ms, finding_count), `scanners_failed_or_skipped`, `owasp_categories_covered`, `validation_gate_summary`, and `adversarial_triage_summary`.
  - Persisted on the scan document in MongoDB (`coverage_ledger` field) and returned by `GET /api/scans/detail/{scan_id}/coverage`.

---

## 5. Verification Strategy

- **Unit tests (no live DB/LLM required):**
  - `backend/tests/test_target_guard.py`: SSRF blocking (metadata IP, loopback, RFC1918, non-HTTP schemes, allowlist override).
  - `backend/tests/test_adversarial_verifier.py`: Separation Rule prompt isolation, verdict parsing, cache hit behavior, no-op when LLM disabled.
  - `backend/tests/test_coverage_ledger.py`: `COMPLETE` vs `PARTIAL` calculation, scanner tracking, OWASP coverage aggregation.
  - `apps/mcp-server/tests/test_mcp_tools.py`: Mocked `ApiClient` tests for all tools, `policy_check` fail-closed on `PARTIAL`, and HTTP transport startup.
- Run `pytest` across both `backend/tests/` and `apps/mcp-server/tests/` and `ruff check` before completion.
