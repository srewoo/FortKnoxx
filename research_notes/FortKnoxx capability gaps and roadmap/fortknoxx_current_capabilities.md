# FortKnoxx: current capabilities (code read, December 2026)

All source links are relative to the repo root `/Users/sharajrewoo/DemoReposQA/FortKnoxx/`. Working tree read on 2026-12-23 (much of it uncommitted). No tests, scans or servers were run, so "tested" means a test file or recorded benchmark exists, not that it passed today.

Maturity labels: **TESTED** = wired into the product and has tests/benchmark; **PARTIAL** = works but narrow or weakly evidenced; **EXPERIMENTAL** = off by default, no support promise; **UNWIRED** = code exists, nothing in the product calls it; **STUB**; **MISSING** = not found by search.

## Which scanners are integrated, and which are default or experimental?

### Takeaway
About 50 scanner flags, mostly wrappers around open-source tools, classed core / supported / experimental and enforced by a test. FortKnoxx's own detection IP is concentrated in the dataflow verifier, CI-workflow / dependency-confusion / MCP-agent-skill rules and the access-control (BOLA/BFLA) suite.

### Cited Findings
- Tiers: core = on by default with benchmark/test evidence; supported = maintained; experimental = off by default. A test enforces that every scanner flag is classified — [feature_tiers.py](backend/engines/feature_tiers.py)
- **SAST (TESTED)**: Semgrep (core; 24 registry packs incl. Java, JS/TS, Python, Go, PHP, Ruby, C#, Django, Flask, Express, React, plus custom rules), Bandit (core), Gosec, ESLint, njsscan; Brakeman and SpotBugs supported but still owe contract tests; Horusec, Pyre (type checker) on by default; CodeQL supported but off by default (needs database build) — [sast_config.py](backend/engines/sast_config.py), [feature_tiers.py](backend/engines/feature_tiers.py), [settings/models.py](backend/settings/models.py)
- Custom rule files: Java/JS/Go/Python web taint, unpinned JWT alg, LLM injection, mass assignment, prototype pollution — [rules/fortknoxx](backend/rules/fortknoxx)
- **Secrets (TESTED, on)**: Gitleaks, TruffleHog (with live provider verification; verified = critical), Git-history-only secrets reported separately, placeholder suppression and secret grading — [trufflehog_scanner.py](backend/scanners/trufflehog_scanner.py), [git_history.py](backend/scanners/git_history.py), [docs/triage.md](docs/triage.md)
- **SCA (TESTED, on)**: Trivy, Grype, OSV-Scanner, pip-audit, npm audit, Snyk (needs account), Syft (inventory + licences), dependency-confusion lint (registry lookup opt-in) — [helpFacts.json](frontend/src/pages/Help/helpFacts.json)
- **IaC**: Checkov (on), Hadolint (on); KICS off by default — [helpFacts.json](frontend/src/pages/Help/helpFacts.json)
- **CI / supply chain (core, on)**: CI workflow scanner (zizmor for GitHub Actions + built-in GitLab/Jenkins rules) — [ci_workflow_scanner.py](backend/scanners/ci_workflow_scanner.py)
- **AI-agent / MCP static (core, on)**: agent skill + mcp.json scanner with poisoning, permissions, secrets, supply-chain, toxic-flow, lockfile-drift checks; optional Cisco skill-scanner — [agent_skill_scanner.py](backend/scanners/agent_skill_scanner.py), [scanners/mcp](backend/scanners/mcp)
- **Container images (PARTIAL)**: no container-image scanning flag in the default repo pipeline; image scanning is an option on the "unified scan" endpoint (`enable_docker`, `docker_images`, default false) — [unified_scan.py](backend/api/routes/unified_scan.py), [docker_scanner.py](backend/engines/specialized/docker_scanner.py)
- **DAST / API**: ZAP live (off, via scanner broker), Nuclei (off), Schemathesis (off, needs base URL); "ZAP (files)" and "API fuzzer" are pattern guesses on files that send no requests (off) — [settings/models.py](backend/settings/models.py)
- **AI/LLM app testing (EXPERIMENTAL)**: LLM security scanner, garak, promptfoo — [feature_tiers.py](backend/engines/feature_tiers.py)
- **Cloud / K8s posture (EXPERIMENTAL)**: Prowler, kube-bench, kube-hunter, Kubescape; a CNAPP correlator exists — [feature_tiers.py](backend/engines/feature_tiers.py), [engines/cnapp](backend/engines/cnapp)
- **Heuristic "AI-powered" scanners (on by default, pattern-based, results go to Needs review)**: business logic, auth scanner — [helpFacts.json](frontend/src/pages/Help/helpFacts.json)
- **Quality (on, not security)**: Pylint, Flake8, Radon, ShellCheck, SQLFluff, Pydeps — [feature_tiers.py](backend/engines/feature_tiers.py)
- **SBOM/licence**: CycloneDX and license scanner flags are experimental and explicitly "not wired into scans"; Syft covers inventory and licences — [feature_tiers.py](backend/engines/feature_tiers.py)
- **Archived**: zero-day GNN/ML engine (ADR-013) — [ADR-013](docs/adr/ADR-013-archive-zero-day-ml-engine.md)
- Scan tiers: fast / deep / auto (auto: deep if >= 500 changed lines in HEAD~1) — [docs/scan-tiers.md](docs/scan-tiers.md). Profiles quick/standard/comprehensive with required scanners, time limit and gate policy — [scan_profiles.yml](backend/rules/profiles/scan_profiles.yml)

### Inferences
- Scanner breadth already matches or exceeds most commercial suites on paper; depth and operationalisation are the gaps.
- `docs/scan-tiers.md` still lists "Zero-day GNN" in the deep tier, which is stale given ADR-013.

### Gaps
- Which binaries are actually installed/working in a given deployment was not checked. The SIE doc notes that scanners other than the seven core ones swallowed their own errors at time of writing — [sie-gap-closure.md](docs/sie-gap-closure.md). Project memory says wrappers historically returned [] on failure; contract tests run nightly ([contract-nightly.yml](.github/workflows/contract-nightly.yml)), results not checked.
- No mobile (Android/iOS binary), binary/artifact, malicious-package (behavioural) analysis, ASPM import of third-party scanner results, or runtime/IAST/RASP capability was found.

## Which languages and frameworks have real depth?

### Takeaway
Own dataflow verification exists for Java, Python, JS/TS and Go, but it only *refutes* scanner findings (reduces false positives); it does not find new issues, except the Java detector. Reachability is Go-only. Everything else is third-party rule coverage.

### Cited Findings
- Registered verifiers: Java, Python, JavaScript/TS, Go, each with env kill switches — [registry.py](backend/engines/triage/dataflow/registry.py)
- The Java component also detects: 94 OWASP and 954 Juliet cases found by no other engine — [unique-true-positives.md](docs/benchmarks/unique-true-positives.md)
- "The verifier only removes findings. It cannot reduce the false negatives." — [go-suite.md](docs/benchmarks/go-suite.md)
- Reachability: Go only, via govulncheck; nothing demoted without a complete analysis — [docs/triage.md](docs/triage.md), [go_reachability.py](backend/scanners/go_reachability.py)
- JS dependencies: only dev/build-only detection from lockfiles (not call reachability) — [dev_dependencies.py](backend/engines/triage/dev_dependencies.py)
- Route extraction from source for Express, Nest, Flask, FastAPI, Django, Spring, Go, Rails and file-based routing — [engines/api_testing/routes](backend/engines/api_testing/routes)
- Intended-authorisation-policy extraction (guards, policy files; missing/broken/undeclared) for JS, Python and others — [engines/api_testing/policy](backend/engines/api_testing/policy)

### Inferences
- No interprocedural, whole-program source-to-sink engine comparable to CodeQL/Semgrep Pro/Snyk Code/Checkmarx was identified as a product default; CodeQL is opt-in. (Verifiers do have some cross-file "project" modules.)
- C#, PHP, Ruby rely entirely on Semgrep/Brakeman/Horusec; C/C++, Kotlin, Swift, Rust have little or no SAST depth (Rust has a cargo-audit wrapper file; its wiring was not verified) — [cargo_audit_scanner.py](backend/scanners/cargo_audit_scanner.py)

### Gaps
- Depth of cross-file analysis in each verifier was not audited line by line.

## What do DAST, API authz testing, access matrix, OOB and multi-role probing do? Authenticated scanning and crawling?

### Takeaway
There is a genuinely differentiated, safety-conscious access-control testing engine (two or more identities, proof protocol with baseline/control/attack, access matrix with baseline diff), but it is API-only (no UI), its BOLA/BFLA suite has no live benchmark yet, and published live-app recall on business/role logic is very low.

### Cited Findings
- **TESTED (unit, fake app); live benchmark pending**: access suite runs discovery pass, canary seeding per identity, a grid of every ID-bearing route x {owner, other users, anonymous, admin}, cleanup; capped at 400 tests; only confirmed findings reach the main list — [access_runner.py](backend/engines/api_testing/access_runner.py), [feature_tiers.py](backend/engines/feature_tiers.py)
- Proof protocol: baseline, negative control, repeated attack, cleanup; deterministic oracles; "An LLM may propose, but never decides"; production write tests need approval; guarded HTTP client with host allowlist, DNS pinning, rate limit, kill switch — [docs/api-testing.md](docs/api-testing.md)
- Identities: header, cookie, login recipes, OAuth2 grants, JWT refresh; secrets encrypted and never returned; test-login endpoint — [identities routes](backend/api/routes/identities.py), [recipes.py](backend/engines/api_testing/recipes.py)
- Access matrix: endpoint x role allowed/denied; approved baseline; widening fails the release gate; PR mode re-tests only routes mapped from `changed_files` (shared middleware changes not narrowed correctly) — [docs/access-matrix.md](docs/access-matrix.md)
- Live opt-in probes on `POST /api/scans/{repo_id}/dast`: write-access (BOLA write/owner forging), NoSQL injection, JWT tampering (alg=none, weak HS256), DOM XSS; plus multi-role probe, GraphQL scanner, CORS and security-header checks, attack-chain correlation, coverage ledger — [README.md](README.md), [dast_orchestrator.py](backend/services/dast_orchestrator.py)
- Traffic ingestion: HAR and Postman upload (supported); listen-mode recording proxy (EXPERIMENTAL); no production interception — [ingest.py](backend/api/routes/ingest.py)
- API catalogue with gap classes and coverage endpoints — [catalog.py](backend/api/routes/catalog.py)
- Crawling: a same-origin HTML BFS crawler (href/form extraction, default max 100 pages) in the orchestrator — [dast_orchestrator.py](backend/services/dast_orchestrator.py). Browser crawling only through ZAP's AJAX spider (firefox-headless), auto-enabled when SPA detected — [zap/config.py](backend/scanners/zap/config.py), [docs/zap-dast.md](docs/zap-dast.md)
- ZAP authenticated scanning: form / JWT / OAuth2 client-credentials, OpenAPI auto-discovery, session reuse — [docs/zap-dast.md](docs/zap-dast.md)
- Fix-and-retest: re-runs proof tests of open confirmed findings — [retest.py](backend/api/routes/retest.py)
- **UNWIRED**: GraphQL authz checks, OAuth flow checks, LLM API checks are "not wired into scans" — [feature_tiers.py](backend/engines/feature_tiers.py). Only BFLA, BL-read and BL-write are imported by the access runner — [access_runner.py](backend/engines/api_testing/access_runner.py)
- **EXPERIMENTAL / effectively unused**: OOB callback server (not interactsh-compatible; HTTP callbacks); its backend client is referenced only by the unwired LLM checks — [apps/oob-server/README.md](apps/oob-server/README.md), [llm_common.py](backend/engines/api_testing/checks/llm_common.py)
- **STUB**: `POST /api/scans/{scan_id}/verify` is a shallow re-probe (CORS, GraphQL, unauthenticated categories) rather than general exploit validation — [verify_sandbox.py](backend/services/verify_sandbox.py)

### Inferences
- Blind SSRF/XXE/blind injection detection via OOB is effectively absent from live scans.
- Planned mass-assignment (MA001/002) and value-tampering (BL013) proof tests were not found as check modules (only `checks/` files listed: auth_bypass, bfla, bl_read, bl_write, gql_*, llm_*, oauth_*).
- Missing relative to Burp/StackHawk/Invicti-class DAST: recorded browser login macros, MFA/SSO login handling, first-party headless-browser crawler, stateful request-smuggling/cache/race testing in live scans (a race-condition tester exists under `engines/logic`, used by the heuristic attack simulator).

### Gaps
- Whether the race-condition / logic simulator ever runs against a live target in a normal scan was not verified.

## What false-positive reduction, deduplication, prioritisation and triage exist?

### Takeaway
This is the strongest area: a layered, explainable triage pipeline with fingerprinting, cross-scanner merge, dataflow refutation, evidence gate, triage memory, LLM second opinion, EPSS/KEV-aware contextual risk and a lifecycle with approvals.

### Cited Findings
- Pipeline stages (all on by default, each switchable): package merge, placeholder-secret suppression, secret grading, history-only secrets, test-code demotion, dataflow refutation, `.fortknoxx/ignore.yml`, dev-dependency demotion, Go reachability, human-decision memory, LLM review, evidence gate. Suppressed/review findings stay on record with reasons — [docs/triage.md](docs/triage.md), [refine.py](backend/services/scan_pipeline/refine.py)
- Stable finding identity from file, weakness and five surrounding lines; CWE families (~80 CWEs into ~25) — [docs/triage.md](docs/triage.md)
- Contextual risk: severity 25, exploitability 20, exposure 15, data sensitivity 15, criticality 15, confidence 10; KEV floored at 90; EPSS fetched per CVE; applied in the pipeline — [contextual_risk.py](backend/services/contextual_risk.py), [sie-gap-closure.md](docs/sie-gap-closure.md), [refine.py](backend/services/scan_pipeline/refine.py)
- Lifecycle states new/open/needs_triage/confirmed/remediation/resolved/false_positive/accepted_risk/expiry_review; risk acceptance needs owner, reason, expiry <= 365 days and an approval; hourly expiry sweep — [sie-gap-closure.md](docs/sie-gap-closure.md)
- Per-rule accuracy computed from human decisions — [triage_memory.py](backend/services/triage_memory.py)
- Trends, top-risk, owners (git blame) and evidence-pack endpoints; a TriageDashboard UI route — [trends.py](backend/api/routes/trends.py), [App.js](frontend/src/App.js)
- Attack-chain correlation endpoints — [scans.py](backend/api/routes/scans.py)

### Inferences
- Gaps versus ASPM leaders: no reachability for JS/Java/Python dependencies, no runtime/deployment context (exposure is hand-entered), no cross-repo/application-level aggregation or SLA/due-date tracking found, no VEX.

### Gaps
- No search hit for SLA tracking was attempted specifically; absence of SLAs is an inference.

## What AI/LLM features exist, and their limits?

### Takeaway
BYOK LLM review, fix advice and diff autofix, plus a fairly rich MCP server, are wired; LLM-app testing is experimental; there is no agentic vulnerability discovery, chat over findings, or automatic fix PR.

### Cited Findings
- Providers: OpenAI, Anthropic, Gemini plus any OpenAI-compatible custom endpoint — [orchestrator.py](backend/llm/orchestrator.py), [custom_llm.py](backend/api/routes/custom_llm.py)
- LLM review can only demote to "needs review", never delete; secrets never sent and key-like values masked; max 150 findings per scan; >= 90% confidence for high, never hides critical; verdicts cached — [llm_review.py](backend/services/scan_pipeline/llm_review.py), [docs/triage.md](docs/triage.md)
- Adversarial "disproof" second pass exists inside the triage pipeline — [adversarial_verifier.py](backend/engines/triage/adversarial_verifier.py), [pipeline.py](backend/engines/triage/pipeline.py)
- Autofix: single-file unified diff, scope check, `git apply --check`, code safety lint, cached; used from the triage and code-review UI. No PR/MR creation or apply step — [autofix.py](backend/services/autofix.py), [route](backend/api/routes/autofix.py)
- AI fix recommendation (markdown) — [ai_fix.py](backend/api/routes/ai_fix.py)
- MCP server tools: scan repo/diff/API/DAST/nuclei, findings search/explain/prioritize, suggest_fix, verify, policy_check, reports, attack surface/chains, coverage, skills and playbooks (stdio). No tool can dismiss findings or approve — [apps/mcp-server](apps/mcp-server/src/fortknoxx_mcp/server.py), [sie-gap-closure.md](docs/sie-gap-closure.md)
- The MCP README still says "Scaffold" and lists `suppress_finding`, contradicting the code/doc above — [apps/mcp-server/README.md](apps/mcp-server/README.md)
- LLM red-team (own scanner, garak, promptfoo) is experimental; endpoint-level LLM checks unwired — [feature_tiers.py](backend/engines/feature_tiers.py)

### Inferences
- No LLM-driven SAST discovery (finding logic flaws from code) as a supported feature; the "business logic" scanner is pattern-based.
- No published accuracy measurement for LLM triage or autofix.

### Gaps
- Autofix fix-success rate: no benchmark found.

## What workflow and enterprise features exist or are missing?

### Takeaway
Tenancy/RBAC, API tokens, approvals, policy gate and Docker-broker hardening are in place; the developer-workflow and integration layer (PR checks/comments, incremental scans, SSO, ticketing, chat, scheduling, SBOM standards, queueing) is largely missing or stubbed.

### Cited Findings
Exists:
- Multi-tenancy + RBAC (admin, security_lead, developer, auditor), central route-policy table and tenant-scoped DB handle; expiring hashed tokens; agent-token restrictions — [ADR-016](docs/adr/ADR-016-multi-tenancy-and-rbac.md), [permissions.py](backend/auth/permissions.py), [test_tenant_scope.py](backend/tests/test_tenant_scope.py). (`docs/sie-gap-closure.md` "Known limits" saying there is none is stale.)
- Release gate API: fails on incomplete scan, fail-on severity, KEV, access widening — [release_gate.py](backend/services/release_gate.py)
- CI: GitLab shell scripts (wait-for-scan, security-gate on jq) and API tokens; Kubernetes job template/network policies — [deployments/gitlab](deployments/gitlab/scripts), [deployments/kubernetes](deployments/kubernetes)
- Local runner: outbound-only, Ed25519-signed job envelopes; default scanners semgrep, trivy, gitleaks — [agent.py](apps/local-runner/src/fortknoxx_runner/agent.py), [runners.py](backend/api/routes/runners.py)
- Git: GitHub/GitLab connect and repo listing; clone with tokens — [integrations.py](backend/api/routes/integrations.py)
- Reports: JSON, CSV, PDF, HTML, evidence pack; OWASP Top 10 and WSTG mapping — [reports.py](backend/api/routes/reports.py), [owasp.py](backend/services/owasp.py), [wstg.py](backend/services/wstg.py)
- Onboarding CLI wizard only (configures env; not a scanning CLI) — [cli/onboard.py](backend/cli/onboard.py)
- Append-only audit log in Mongo (optional Postgres) — [audit_writer.py](backend/services/audit_writer.py). No audit read route was found in `api/routes`.
- Scanner broker is the only Docker-socket holder — [docker-compose.yml](docker-compose.yml), [ADR-012](docs/adr/ADR-012-docker-socket-scanner-broker.md)
- Optional OpenTelemetry tracing — [telemetry.py](backend/utils/telemetry.py)

Stub / unwired:
- **STUB: diff scan**. `POST /api/scans/{repo_id}/diff` only inserts a "queued" scan record; nothing executes it — [scans.py](backend/api/routes/scans.py) (`start_diff_scan`), confirmed by the comment '"diff" scans are only recorded here' in [scan_recovery.py](backend/services/scan_recovery.py). The MCP `scan_diff` tool presumably relies on this (inference).
- **PARTIAL: webhooks**. HMAC-signed outbound webhooks registered for `scan.completed`/`scan.failed`, but the only dispatch call found is `scan.completed` in the DAST orchestrator; repository (SAST/SCA) scans never fire it — [webhooks.py](backend/services/webhooks.py), [dast_orchestrator.py](backend/services/dast_orchestrator.py)
- **UNWIRED**: DefectDojo and Dependency-Track clients (imported only by tests) — [integrations](backend/integrations)
- **UNWIRED**: job queue/worker/scheduler (`backend/jobs/`, imported nowhere outside itself), although compose runs Redis — [jobs](backend/jobs), [docker-compose.yml](docker-compose.yml)
- **UNWIRED**: SOC2/ISO27001/PCI-DSS/HIPAA compliance mapper, executive report, report generator (no imports from api/services) — [reporting](backend/reporting)
- **PARTIAL**: SARIF 2.1.0 exporter exists; the reports route imports only the HTML exporter and no API route for SARIF was found — [sarif.py](backend/exporters/sarif.py), [reports.py](backend/api/routes/reports.py)
- **PARTIAL**: `auto_scan` flag is stored on repositories but no inbound push/PR webhook endpoint exists to act on it — [git_integration.py](backend/settings/git_integration.py), [router_registry.py](backend/api/router_registry.py)
- **PARTIAL**: `/api/sbom/{repo_id}` returns a custom JSON package list, not CycloneDX or SPDX — [findings.py](backend/api/routes/findings.py)

Missing (searched api/services/auth/engines/scanners/integrations etc., no implementation found):
- SSO: SAML / OIDC (only token + cookie session) — [auth_session.py](backend/api/routes/auth_session.py)
- Jira, Slack/Teams, email notifications — [router_registry.py](backend/api/router_registry.py) (no such routes)
- PR/MR comments, check runs, a published GitHub Action / GitLab component
- IDE plugin (only MCP), scanning CLI, pre-commit hook for users
- Scheduled scans (scheduler unwired), VEX, monorepo/project-path support, SCIM/user accounts UI
- Frontend has no screens for DAST launch, identities, access matrix, approvals, policies/gate, webhooks or SBOM (based on API paths referenced in `frontend/src`; the gate appears only as curl help text) — [App.js](frontend/src/App.js), [SetupSections.jsx](frontend/src/pages/Help/SetupSections.jsx)

### Inferences
- The absence of PR-time feedback plus the stub diff scan is probably the biggest gap versus Snyk/Semgrep/GitHub Advanced Security/Aikido.

### Gaps
- Branch/PR scanning can be approximated via repository `branch` and fast tier; per-PR baseline ("new findings only") comparison for SAST was not found but not exhaustively searched.

## What measured accuracy exists?

### Takeaway
Java SAST numbers are excellent on OWASP Benchmark, moderate on Juliet, weak recall on Python; real-app static precision is 47-67%, live DAST main-list precision 35-37% with near-zero business-logic recall.

### Cited Findings
Run 20261130T112144Z (predates current uncommitted code) — [latest.md](docs/benchmarks/latest.md):
| Dataset | FortKnoxx precision / recall / F1 / FPR / Youden | Raw Semgrep |
|---|---|---|
| OWASP Benchmark 1.2 (Java) | 0.935 / 0.935 / 0.935 / 0.069 / 0.866 | 0.698 / 0.869 / 0.774 / 0.401 / 0.468 |
| Juliet Java | 0.799 / 0.562 / 0.660 / 0.141 / 0.421 | 0.716 / 0.405 / 0.518 / 0.161 / 0.245 |
| SecurityEval (Python, vulnerable-only) | - / 0.512 / - | recall 0.388 (Bandit 0.215) |

- Weak spots: OWASP LDAP injection FPR 0.875; trust boundary recall 0.518; Juliet LDAP FPR 0.892 — [latest.md](docs/benchmarks/latest.md)
- Java verifier does not treat command-line, env, file or DB input as attacker input, which explains most Juliet misses — [docs/triage.md](docs/triage.md)
- Go suite (42 cases, written by the verifier's author, explicitly not independent): 16 TP, 5 FP, 6 FN after verification; 0 true positives suppressed — [go-suite.md](docs/benchmarks/go-suite.md). (`docs/triage.md` states "22 of 22 real cases found with 1 false alarm", which contradicts go-suite.md's table: 16 of 22 — [docs/triage.md](docs/triage.md). The difference may be rules added after that run; unresolved.)
- Full product static scans: Juice Shop (dev set) injection/XSS/redirect/SSRF recall 6/6, + misconfig 8/11, main-list precision 67%/79%; NodeGoat (held out) 5/5, 9/12, 47%/88%; full-scope recall 8/22 and 9/17 — [README.md](README.md)
- Live DAST: Juice Shop Tier A 3-4/10, Tier B 1-2/16, precision 35%/81%; NodeGoat Tier A 7-8/10, Tier B 0/6, precision 37%/90%; ZAP active scan nondeterministic — [README.md](README.md)
- (Precision pairs are "TP / TP+hardening".) The DAST figures predate the live validation of the access suite, which is still pending — [feature_tiers.py](backend/engines/feature_tiers.py); crAPI ground-truth harness exists — [benchmarks/dast](benchmarks/dast)
- No independent numbers for JS/TS verifier precision (it refuted nothing on Juice Shop/NodeGoat), secrets, SCA, IaC or LLM features — [README.md](README.md)
- Test estate: ~1,215 test functions across backend and apps (counted by grep); CI coverage floor 65% — [ci.yml](.github/workflows/ci.yml)

### Inferences
- The OWASP Benchmark score is likely optimistic for real code because the Java verifier was developed against that style of code.

### Gaps
- No BigVul results published although the harness lists it; no crAPI/VAmPI results found in docs.

## What architectural weaknesses limit it?

### Takeaway
Single-process execution with no queue, synchronous clone inside the request, one datastore, and size/lint debt limit scale and reliability.

### Cited Findings
- Scans run as FastAPI `BackgroundTasks` in the API process; 1-hour total timeout, 5 min per scanner — [scan_start.py](backend/api/routes/scan_start.py), [scan_limits.py](backend/utils/scan_limits.py)
- `git clone --depth 1` is awaited inside the POST request before it returns (timeout 300 s per branch candidate, with fallback to main/master/develop/dev, so a wrong branch can be silently substituted) — [repo_clone.py](backend/services/scan_pipeline/repo_clone.py), [scan_start.py](backend/api/routes/scan_start.py)
- Restart handling is by recovery of orphaned scans, not resumption via queue — [scan_recovery.py](backend/services/scan_recovery.py)
- AI scan limited to 500 files, files > 500 KB skipped; repo warning at 500 MB — [scan_limits.py](backend/utils/scan_limits.py)
- MongoDB only for app data; Postgres models unused (ADR-015 Proposed) — [ADR-015](docs/adr/ADR-015-single-datastore-mongo.md)
- 55 files are over the 300-line limit in the ratchet baseline (e.g. report_generator.py 684, dast_orchestrator.py 708, pdf_report.py 530, scans.py 469) — [file_size_baseline.json](scripts/file_size_baseline.json)
- No incremental SAST: every repository scan is a fresh shallow clone and full run; only LLM verdicts and autofix are cached — [repo_clone.py](backend/services/scan_pipeline/repo_clone.py), [docs/triage.md](docs/triage.md)
- Semgrep depends on remote registry packs at run time; a removed pack previously aborted the whole scan — [sast_config.py](backend/engines/sast_config.py)

### Inferences
- Horizontal scaling of the backend is limited: in-process tasks and local clone directories.
- No API rate limiting middleware was found (rate limiting appears only in outbound testing code); this is an inference from a keyword search, not an audit.

### Gaps
- Real throughput / largest repo handled: no load or performance data found.

## What does the owner's own roadmap already plan?

### Takeaway
The plans concentrate on tenancy, sandboxing, verifiers (largely done) and API/authz testing (partly done); CLI/CI templates, integrations, SSO and queueing are deferred or absent.

### Cited Findings
- `imppln.md` (2026-12-21): tenancy/RBAC, Docker socket hardening, Python/JS/Go dataflow. All three now appear implemented — [imppln.md](imppln.md), [ADR-016](docs/adr/ADR-016-multi-tenancy-and-rbac.md), [ADR-012](docs/adr/ADR-012-docker-socket-scanner-broker.md), [registry.py](backend/engines/triage/dataflow/registry.py)
- `improvedVersion.md`: F1-F21 and B1-B13 (Pynt-class API testing). Phases 1-3 quick wins, live access foundation and access core; Phase 4 MCP analysis, LLM endpoint tests, OOB, OAuth, GraphQL, fix-retest, traffic ingestion; success targets Juice Shop Tier B >= 8/16, NodeGoat >= 3/6, precision >= 60% toward 90% — [improvedVersion.md](improvedVersion.md)
- Deferred/skipped: eBPF/traffic mirroring/gateway connectors, drift watch, MCP runtime gateway, invariant mining, grey-box tracing, snapshot/restore, LLM traffic generation, five CI templates, Burp extension, Jira two-way sync ("low value until the CLI (F17) exists") — [improvedVersion.md](improvedVersion.md)
- A patent freedom-to-operate review gate is named for traffic-ingestion and business-logic testing features (F1, F3, F6) — [improvedVersion.md](improvedVersion.md), [ADR-011](docs/adr/ADR-011-live-api-testing-patent-scope.md)
- Kafka remains a planned follow-up (ADR-004 accepted, not implemented); ADR-015 (Mongo only) is Proposed — [ADR-004](docs/adr/ADR-004-kafka-topic-taxonomy.md), [ADR-015](docs/adr/ADR-015-single-datastore-mongo.md)
- ADR-014 narrows product focus to dataflow SAST, supply chain, CI and API authz; CNAPP and LLM red-teaming are experimental — [ADR-014](docs/adr/ADR-014-product-focus-and-feature-tiers.md), [feature_tiers.py](backend/engines/feature_tiers.py)

### Inferences
- Highest-leverage unplanned-or-unfinished items for comparison with leaders: (1) working diff/PR scanning with PR comments/checks, (2) real job queue + scheduling + inbound webhooks, (3) wire already-written code (SARIF, webhooks, DefectDojo/DTrack, compliance reports, GraphQL/OAuth/LLM checks, OOB), (4) standard SBOM/VEX export, (5) SSO and ticket/chat integrations, (6) dependency reachability beyond Go, (7) UI for DAST/access matrix, (8) live benchmarking of the access suite.
- A recommendation to expand CNAPP/LLM red-teaming would cut against ADR-014's stated focus.

### Gaps
- Whether improvedVersion.md task status is tracked anywhere was not found; implementation status above was checked only for the items cited.
