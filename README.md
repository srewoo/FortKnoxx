# FortKnoxx 🔒

**Self-hosted application security platform** — orchestrates ~30 SAST / SCA /
secrets / IaC / DAST scanners, re-checks SAST findings with a dataflow
verifier to cut false positives, and publishes reproducible precision/recall
numbers (OWASP Benchmark, NIST Juliet, SecurityEval) instead of marketing
claims.

---

## ✨ What's New in v1.1

Shipped on top of the v1.0 scanner platform:

| Feature | What it does | Docs |
| --- | --- | --- |
| **Docker Compose stack** | `make up` runs mongo + backend + scanner-broker + frontend with healthchecks. The backend has no Docker socket ([ADR-012](docs/adr/ADR-012-docker-socket-scanner-broker.md)) | [`docker-compose.yml`](docker-compose.yml) |
| **Triage engine** | Cross-scanner dedup via fingerprint + CWE family map, LLM verdict cache, `.fortknoxx/ignore.yml` | [`docs/triage.md`](docs/triage.md) |
| **Two-tier scan model** | `?tier=fast\|deep\|auto` — secs for PR builds, minutes for nightlies | [`docs/scan-tiers.md`](docs/scan-tiers.md) |
| **LLM autofix** | Returns *unified diffs* validated by `git apply --check`, cached per `(fingerprint, file_hash)` | [`docs/autofix.md`](docs/autofix.md) |
| **API authentication** | Every `/api` route requires a token (Bearer or HttpOnly session cookie); per-runner tokens for local runners; CORS allowlist | [Auth](#auth) |
| **Dataflow verifier + detector** | Java, Python, JS/TS and Go engines that refute provably-safe SAST findings (fail open); the Java detector also finds cross-method/file taint flows Semgrep OSS can't | [`backend/engines/triage/dataflow/`](backend/engines/triage/dataflow/) |
| **Single sign-on** (experimental, off by default) | OpenID Connect with roles from your provider; API tokens keep working. Run against Keycloak only so far | [`docs/runbooks/sso.md`](docs/runbooks/sso.md) |
| **Browser sign-in and crawl** (experimental, off by default) | Test users sign in through a sandboxed Chromium; a live scan can open the pages and record which routes they call, holding back every write. Run on Juice Shop; not yet run against a real identity provider | [`docs/runbooks/browser-login.md`](docs/runbooks/browser-login.md) |
| **Cross-file taint analysis** (experimental, off by default) | Opengrep with FortKnoxx's own rules follows a value from one file to another. Measured on synthetic suites and our own fixtures only | [`ADR-029`](docs/adr/ADR-029-cross-file-engine.md) |
| **Fix pull requests** (experimental, off by default) | On a person's click, opens a pull request with a checked fix in a repository that allows it. Tested against a local Git server and stand-in host APIs, not yet against GitHub or GitLab | [`ADR-034`](docs/adr/ADR-034-fix-pull-requests.md) |
| **Tenants, roles, scoped tokens** | Every route has a declared permission (default deny); the database handle itself is limited to the caller's tenant and repositories | [`ADR-016`](docs/adr/ADR-016-multi-tenancy-and-rbac.md) |
| **Access matrix gate** | Records which role can call what, per scan; widening against an approved baseline fails the release gate | [`docs/access-matrix.md`](docs/access-matrix.md) |
| **Scanner contracts** | Every default-on wrapper is tested nightly against a known-vulnerable fixture with the real tool; core scanners are re-checked at runtime and a silent zero marks the scan PARTIAL | [`docs/scanner-contracts.md`](docs/scanner-contracts.md) |
| **Benchmark harness** | `make benchmark` against OWASP Benchmark / NIST Juliet / SecurityEval → precision / recall / F1 / Youden | [`docs/benchmarks/latest.md`](docs/benchmarks/latest.md) |
| **Risk + trends + owners** | EPSS-weighted risk score, `git blame` owner attribution, trend dashboard, SOC2/PCI evidence ZIP | [`docs/reporting.md`](docs/reporting.md) |
| **CNAPP-lite + OTel** | Code↔cloud correlation via IaC resources; OpenTelemetry tracing on FastAPI + scanner / LLM spans | [`docs/cnapp-and-otel.md`](docs/cnapp-and-otel.md) |
| **SIE gap closure** | Stored approvals for production actions, human triage lifecycle with expiring risk acceptance, PARTIAL scans + server-side release gate, signed runner jobs, scan profiles, six-factor risk with CISA KEV, 10 more MCP tools, `/api/v1` + `/ready`, KICS / Kubescape / agent-skill scanners | [`docs/sie-gap-closure.md`](docs/sie-gap-closure.md) |
| **ZAP DAST overhaul** | Automation Framework YAML, real auth (form / JWT / OAuth2-cc), AJAX spider, OpenAPI auto-discovery, session reuse, triage dedup | [`docs/zap-dast.md`](docs/zap-dast.md) |

**Tests:** `cd backend && venv/bin/python -m pytest tests` (backend, incl. API
auth default-deny walk over every route, runner negative tests, dataflow
soundness regressions, Semgrep rule fixtures via `semgrep --test`) plus
`benchmarks/harness/test_metrics.py`. Real-binary scanner contracts:
`FORTKNOXX_CONTRACT=1 venv/bin/python -m pytest tests/contract`.

### 📊 Measured detection quality (reproduce with `make benchmark`)

`fortknoxx` = the production SAST stack: Semgrep (shared config) + Bandit +
Gosec + the Java dataflow detector, followed by the dataflow verifier.
"Raw" = the same scanners with no verification. Scoring follows the OWASP
Benchmark scorecard (a case counts only if the reported weakness matches);
**Youden = TPR − FPR** (0 = coin flip, 1 = perfect).

| Dataset | Cases | Raw recall / FPR / Youden | **FortKnoxx recall / FPR / Youden** |
| --- | ---: | --- | --- |
| OWASP Benchmark 1.2 (Java) | 2,740 | 86.9% / 40.1% / 0.468 | **93.5% / 11.7% / 0.818** (precision 89.5%) |
| NIST Juliet 1.3 (Java, 10 injection/XSS/path CWEs, testcase-level) | 12,210 | 40.5% / 16.1% / 0.245 | **58.9% / 15.9% / 0.430** (precision 78.8%) |
| SecurityEval (Python, vulnerable-only) | 121 | 38.8% recall | **51.2% recall** |

Measured on 25 December 2026. Precision on the Java suites is lower than the
95.4% and 80.7% published before: the verifier no longer removes a finding it
cannot disprove, so more false positives stay visible and no real one is hidden.

Soundness: across both Java datasets the verifier suppressed **zero** real
vulnerabilities that raw Semgrep had found (checked per case on every run).

**On real vulnerabilities the figures are much lower.** Of publicly fixed flaws in
open-source Python, JavaScript/TypeScript, Java and Go projects, `fortknoxx`
reported 13 of 54 (24%) on the flawed lines and raw Semgrep 7 of 56 (12%). Small
sample, static scanner only, measured on 26 December 2026:
[`benchmarks/cve_corpus`](benchmarks/cve_corpus/README.md).

**Read these numbers honestly:**
* The verifier was developed against OWASP Benchmark; Juliet started as a
  held-out set but its failures were used to fix soundness bugs and shape the
  detector, so neither is a pristine hold-out any more.
* Juliet's "local" sources (env vars, files, console, properties) are out of
  scope for the remote threat model; findings fed by them are kept but never
  refuted or confirmed, which is why that slice scores near zero.
* SecurityEval has no safe samples, so it measures recall only. New Python
  rules were noise-checked on ~260K lines of Flask/Werkzeug/Jinja/Django/
  FastAPI/Requests code: 9 hits, 3 of them real.
* The dataflow verifier covers Java, Python, JavaScript/TypeScript and Go
  (the last three added 2026-12-22;
  zero true positives suppressed on SecurityEval, but SecurityEval has no safe
  samples so its precision gain is unmeasured). On Juice Shop and NodeGoat
  the JS/TS verifier refuted none of Semgrep's findings, so precision there is
  unchanged. The Go numbers come from a suite we wrote ourselves
  ([`docs/benchmarks/go-suite.md`](docs/benchmarks/go-suite.md)): a
  regression signal, not an independent measure.

#### Real web applications (end-to-end through the API)

Full product scans (default tier) of two deliberately vulnerable web apps,
scored against ground truth fixed *before* scanning. Precision covers the
main finding list only; heuristic-engine leads sit in the "Needs review" tier.

| App | Injection/XSS/redirect/SSRF recall | + misconfig | Main-list precision (TP / TP+hardening) |
| --- | --- | --- | --- |
| OWASP Juice Shop v19.1.1 (TypeScript/Angular) — *dev set* | 6/6 (was 2/6) | 8/11 | 67% / 79% (was 33% / 40%) |
| OWASP NodeGoat (Express/Mongo) — *held out* | 5/5 | 9/12 | 47% / 88% |

Juice Shop's misses informed the JS rules, so only NodeGoat is an honest
test. Business-logic, access-control and data-file flaws (e.g. guessable
security answers, hidden routes) are not statically detectable and are
listed as misses in the full-scope recall (8/22 and 9/17).

#### Live applications (DAST: ZAP + Nuclei + Schemathesis + multi-role probe)

`POST /api/scans/{repo_id}/dast` against running apps in Docker (Colima),
two logged-in test users, scored against ground truth fixed before scanning.
Tier A = what an authenticated generic scanner should find; Tier B = needs
business/role knowledge (forged writes, JWT forgery, XXE upload, CSRF flows…).

| App | Tier A recall | Tier B recall | Main-list precision (TP / TP+hardening) | High-severity findings real |
| --- | --- | --- | --- | --- |
| Juice Shop v19.1.1 — *dev set* (shipped build) | 0/10 | 0/16 | 0% / 50% (4 findings) | — |
| Juice Shop v19.1.1 — *dev set* (fixed, 2 runs) | 3–4/10 | 1/16 | 35% / 81% | 3/4 |
| Juice Shop v19.1.1 — *dev set* (+ extra probes) | 3/10 | 2/16 | — | — |
| NodeGoat — *held out* | 7/10 (8 incl. review) | 0/6 | 37% / 90% | 7/8 |
| NodeGoat — *held out* (+ extra probes) | 8/10 (9 incl. review) | 0/6 | — | — |

Juice Shop independently confirmed five exploits during the scan (its own
challenge tracker marked *View Basket*, *Confidential Document*, *Exposed
Metrics*, *Error Handling*, *Deluxe Fraud* solved) — the basket IDOR came from
the multi-role prober reading another user's basket. ZAP's active scan is
nondeterministic: login SQLi was found in one of two runs.

As shipped, live scanning could not run at all: no API registered a target
URL (every scan was rejected), Swagger-UI HTML was treated as a spec and
crashed ZAP, ZAP's work dir wasn't mountable under Docker Desktop/Colima,
the hard timeout (10 min) was shorter than ZAP's own budget (60 min),
bearer/cookie auth never reached ZAP, the recon endpoint never ran Nuclei,
and the Schemathesis wrapper used removed CLI flags.

Extra opt-in live detectors (flags on `POST /api/scans/{repo_id}/dast`), each
fires only when it has a control so permissive apps don't yield false positives:

* `enable_write_access` — `WriteAccessProbe`: creates a resource as user A,
  then checks whether user B can PUT/DELETE it or forge the owner field on
  create (CWE-639/915). Benign payloads, self-cleaning. Found **6 real issues**
  on Juice Shop incl. cross-user product tampering (`PUT /api/Products`).
* `enable_nosql` — `NoSqlProbe`: Mongo-operator injection (`[$ne]`, `[$gt]`,
  `$where`, `{$ne:null}` login bypass) into query params, discovered GET
  search forms, and login JSON, each with a baseline (CWE-943). Caught
  NodeGoat's held-out `$where` sink (N9).
* `enable_jwt_tampering` — `JwtProbe`: forges `alg=none` and cracks weak HS256
  keys, replayed against an endpoint proven to require auth (CWE-347/326).
* `enable_dom_xss` — ZAP's browser-driven DOM XSS rule (40026) + forced AJAX
  spider.
* ZAP findings are relabelled from the authoritative plugin-id map, so a
  code-injection finding is no longer mis-reported as SQL injection.

Remaining gaps: reflected/DOM XSS on some SPA sinks, SSRF, XXE upload,
session fixation, and business logic.

Before this work the shipped product scored ~0 on all of the above: its
pinned Semgrep could no longer parse the rule registry and every SAST scan
silently returned zero results (see Troubleshooting).

**Cost ceiling:** every LLM-using feature has fingerprint caching. Every
cloud feature uses free OSS or free APIs (FIRST EPSS, OTel collector).
Marginal LLM cost only. A local model can be set up as the custom endpoint
in Settings; `FORTKNOXX_AUTOFIX_LLM=ollama` is not wired (the provider is
rejected).

---

## 🌟 Key Features

**What FortKnoxx stands behind** ([ADR-014](docs/adr/ADR-014-product-focus-and-feature-tiers.md)):
SAST with dataflow verification, supply-chain and CI/CD scanning, and proven
API authorisation testing, behind a human-gated MCP boundary. Every feature
carries a tier in `backend/engines/feature_tiers.py`:

- **Core**: on by default, backed by a published benchmark or a behaviour test.
- **Supported**: maintained wrappers. The default-on ones still owe a contract test.
- **Experimental**: off by default, no support promise. This covers LLM
  red-teaming (LLM scanner, garak, promptfoo), CNAPP (Prowler, kube-bench,
  kube-hunter, Kubescape), the recording proxy, the OOB server and the
  OAuth/GraphQL/LLM API checks. Enable the non-scanner ones with
  `FORTKNOXX_EXPERIMENTAL=recording_proxy,…`.

### 🔬 Dataflow-verified SAST

- Semgrep (25 registry packs + FortKnoxx custom taint packs for Java and
  Python web apps) + Bandit + Gosec, run from one shared config
  (`backend/engines/sast_config.py`) used by both production and the benchmark.
- Every Java, Python, JS/TS and Go injection / XSS / path-traversal / SSRF finding is
  re-checked by an intraprocedural **dataflow verifier** (`backend/engines/triage/dataflow/`;
  per-language switches `FORTKNOXX_DATAFLOW_VERIFY_JAVA=0` / `_PYTHON` / `_JS` / `_GO`):
  constant folding, dead-branch elimination, map/list slot tracking,
  per-weakness sanitizers, same-file helper calls. Provably safe findings move
  to `suppressed_findings` with a reason (auditable, never deleted); anything
  it can't model is kept (fail open). Rollback: `FORTKNOXX_DATAFLOW_VERIFY=0`.

### 🤖 Experimental / runtime engines

The ML "zero-day" detector was removed after benchmarking showed its GNN put
the same labels on every file at ~0.5 confidence
([ADR-013](docs/adr/ADR-013-archive-zero-day-ml-engine.md)).

#### 1. Business logic scanner (static)
- Reads request flows out of the source and checks rules over them: IDOR,
  workflow bypass, race conditions, price manipulation (8 violation types)
- Sends no requests. Proof on a running application comes from live testing
  (the access suite and the FK-BL checks below), not from this scanner

#### 2. LLM security scanner (experimental, off by default)
- Wraps Garak and Promptfoo alongside FortKnoxx's own payloads
- 160 generated payloads in 10 categories; a scan sends a sample of 5 or 10
- Tests the model provider or a custom endpoint with your key

#### 3. Auth scanner (static)
- Finds JWT, OAuth and session mistakes in source code
- Live JWT checks (`alg=none`, weak HS256 keys) are a separate, opt-in probe
  in live scans. OAuth and session flows are not tested live

#### 4. Agent-driven live testing (experimental, off by default)
- A model chooses which access-control checks to run; the proof protocol
  decides each one. See [`docs/agent-pentest.md`](docs/agent-pentest.md)
- Not yet measured against the benchmark apps

### 🔧 Scanner integrations
- **CodeQL** — supported, off by default (it needs a database build)
- **Docker** — Trivy CVE, hadolint
- **IaC** — checkov; kube-bench (experimental)
- **OWASP ZAP DAST** — full Automation Framework with auth + SPA crawl + OpenAPI auto-discovery

### 📊 One findings list
- 25+ external tool wrappers and FortKnoxx's own checks report into one list
- Risk scoring 0–100 with EPSS, reachability, asset criticality
- Compliance mapping: OWASP Top 10, CWE, MITRE ATT&CK, PCI-DSS, HIPAA, SOC 2
- Trend dashboards, owner attribution, top-risk lists
- Export formats: JSON, SARIF, PDF, CSV, evidence-pack ZIP

### 🎨 Modern Web Interface
- React dashboard with shadcn/ui
- Real-time scan progress, risk gauges, code-snippet drill-down
- Settings UI with encrypted API-key storage

---

## 🚀 Quick Start

### Prerequisites

- **Docker + Docker Compose** (recommended path)
- *or* Python 3.10+ / MongoDB / Node.js 16+ / Yarn (manual path)

### Option A — Docker (recommended)

```bash
git clone https://github.com/your-org/FortKnoxx.git
cd FortKnoxx

# 1. Configure secrets
cp env.sample .env
openssl rand -hex 32                                                 # JWT_SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"   # ENCRYPTION_MASTER_KEY
make broker-token            # FORTKNOXX_SCANNER_BROKER_TOKEN(+_HASH) for ZAP via the broker
openssl rand -hex 24                                                 # MONGO_ROOT_PASSWORD
# edit .env, paste all five values; compose will not start without the database login

# 2. Bring up the full stack
make up                       # mongo + backend + scanner-broker + frontend
make logs                     # tail everything
make down                     # stop
```

The database needs that login and publishes no port; only the other containers
reach it. **Upgrading an install that already has data?** Follow
[docs/runbooks/mongo-enable-auth.md](docs/runbooks/mongo-enable-auth.md) first.

Then open **http://localhost:3000** and sign in with an API token. On first
start the backend generates one (it never runs unauthenticated):

```bash
docker compose exec backend cat /var/lib/fortknoxx/.fortknoxx_admin_token   # Docker
cat backend/.fortknoxx_admin_token                         # local install
```

For production set `FORTKNOXX_API_TOKEN_HASHES` (SHA-256 of each token) and an
explicit `CORS_ORIGINS`; see `env.sample`. CLI/CI/MCP clients send
`Authorization: Bearer <token>`.

The Makefile also has `make build`, `make rebuild`, `make shell-backend`,
`make benchmark`, `make clean`.

### Option B — Local install

```bash
# install scanners + Python deps
chmod +x install_all_scanners.sh
./install_all_scanners.sh

# configure
cp .env.sample backend/.env   # then edit it as above

# start
./start_servers.sh            # mongo + backend (8000) + frontend (3000)
./stop_servers.sh             # stop
```

---

## ⚙️ Configuration

`.env` lives at the repo root for the docker stack and at `backend/.env`
for the manual stack. Required keys:

```env
# Database (docker compose builds MONGO_URL from the two login values)
MONGO_ROOT_USERNAME=fortknoxx
MONGO_ROOT_PASSWORD=<openssl rand -hex 24>
# Local run. A database on another host must carry credentials in the URL.
MONGO_URL=mongodb://localhost:27017
DB_NAME=fortknox_db

# Required security keys
JWT_SECRET_KEY=<openssl rand -hex 32>
ENCRYPTION_MASTER_KEY=<Fernet.generate_key>

# Optional LLM keys (BYOK — also configurable via Settings UI)
# OPENAI_API_KEY=sk-...
# ANTHROPIC_API_KEY=sk-ant-...
# GEMINI_API_KEY=AIza...

# Scanner tokens
# GITHUB_TOKEN=ghp_...
# SNYK_TOKEN=...
```

### Network exposure

| Variable | What it controls | Default |
| --- | --- | --- |
| `FORTKNOXX_API_DOCS` | Serve `/docs`, `/redoc` and `/openapi.json` without a login (development) | `false` |
| `FORTKNOXX_AUTH_RATE_LIMIT` | Different rejected tokens (any route) accepted per address and minute before a `429`; `0` turns it off. Counted per API process | `10` |
| `FORTKNOXX_ALLOW_UNAUTHENTICATED_DB` | Start against a database on another host with no credentials in `MONGO_URL` | unset |

The API sends `nosniff`, `X-Frame-Options`, `Referrer-Policy` and a
Content-Security-Policy, plus HSTS over HTTPS. While an address is blocked,
every token from it is refused, right or wrong, so guessing cannot confirm one.
A browser that signed in keeps working (it holds a signed `fk_device` cookie for
its token); CLI, CI and MCP clients on the same address wait up to a minute.
Checks that fail because the database is down count too. Requests without a
token are not counted. Behind a reverse proxy every client shares the proxy's
address for the rate limit unless you set uvicorn's `FORWARDED_ALLOW_IPS` to
that proxy. Neither compose nor the API terminates
TLS: put a TLS proxy in front before exposing ports 3000 and 8000.

### v1.1 feature flags

| Variable | What it controls | Default |
| --- | --- | --- |
| `FORTKNOXX_TRIAGE` | LLM second opinion on code findings, once a provider is set up. Sends the surrounding code to that provider, with key-like values masked | `1` |
| `FORTKNOXX_TRIAGE_MAX_FINDINGS` | Most new findings sent to the LLM per scan; earlier answers are reused | `150` |
| `FORTKNOXX_REACHABILITY` | Demote vulnerable Go packages the code never calls (needs `govulncheck`) | `1` |
| `FORTKNOXX_TRIAGE_MEMORY` | Carry people's decisions over to the next scan | `1` |
| `FORTKNOXX_PLACEHOLDER_SECRETS` | Drop "hard-coded secret" findings on dummy values and names | `1` |
| `FORTKNOXX_AUTOFIX_LLM` | Override autofix provider: `openai`, `anthropic`, `gemini` or `custom` | unset |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Enable OpenTelemetry tracing → ship spans to a collector | unset (off) |

### API keys via Settings UI

1. Start the app, navigate to **Settings** (`/settings`).
2. Add keys for OpenAI / Anthropic / Gemini / GitHub / Snyk.
3. All keys are AES-256 encrypted and stored in MongoDB.

### Extended runtime scanners (DEEP tier)

Six extended scanners are wired into the main scan but need external context
beyond the repo, so each **skips loudly (never blocks the scan)** until you
provide it. Toggle them on in Settings, then supply:

| Scanner | Enable flag | Required context | Where it comes from |
|---|---|---|---|
| Schemathesis | `enable_schemathesis` | `schemathesis_base_url` (running API) | Scanner settings |
| garak | `enable_garak` | LLM key + `garak_model_type` / `garak_model_name` | API-key store + settings |
| promptfoo | `enable_promptfoo` | a `promptfooconfig.*` in the repo | repo |
| Prowler | `enable_prowler` | ambient cloud creds + `prowler_provider` (aws/gcp/azure) | env + settings |
| kube-bench | `enable_kube_bench` | ambient kubeconfig + `kube_bench_targets` | env + settings |
| kube-hunter | `enable_kube_hunter` | ambient kubeconfig or `kube_hunter_remote` | env + settings |

Secrets (LLM keys, cloud creds, kubeconfig) are read from the encrypted API-key
store or ambient environment — never stored in `scanner_settings`. Enabling a
scanner without its context is safe: it logs a skip and the scan continues.

### Pull request checks

Open a repository, choose **Pull Requests** (GitLab: **Merge Requests**) and
switch the checks on. Add the address and secret shown there as a webhook on
GitHub or GitLab. Every pull request is then scanned, and FortKnoxx sets a commit
status, keeps one summary comment up to date and comments on the lines to fix.

* Only problems the pull request adds can fail the check. Unknown problems in
  older code of the changed files are listed, but never block.
* An incomplete scan is reported as an error, not as passed.
* A pull request can't mute its own problems: its changes to known scanner
  settings (`.semgrepignore`, `.npmrc` and others) are undone for the scan,
  FortKnoxx's own settings (`.fortknoxx/ignore.yml` and `mcp-approved.json`) are
  read from the target branch, comments it adds such as `nosemgrep` have no
  effect (nor do old ones in a file it renames into use), and new or renamed
  files get no benefit from being named like tests or development requirements.
  A folder where a settings file belongs fails the scan.
* A scan started through `POST /api/scans/{id}/diff` reports on the pull request
  only if it compared with the branch the pull request merges into, and it never
  turns a check that has not passed into a passing one.
* A person can dismiss a finding on the scan's page, which updates the check.
  The developer role may do this, but if the finding would fail the release gate
  it keeps failing until a security lead or admin approves
  (`FORTKNOXX_DISMISSAL_REVIEW`, see `docs/adr/ADR-020-dismissal-review.md`).
  `GET /api/findings/{id}/history` shows who did.
* The repository's Git token must be allowed to write commit statuses and
  comments (GitHub: Commit statuses and Pull requests, write; GitLab: `api`).

In a pipeline, use `apps/cli/fortknoxx.py` (only needs Python) or the ready-made
steps in `apps/ci`. Other tools can read SARIF
(`GET /api/scans/detail/{id}/sarif`), CycloneDX (`/api/sbom/{repo}/cyclonedx`)
and OpenVEX (`/api/scans/detail/{id}/vex`).

### Live tests of a running app

Open a repository and choose **Live Testing**. Enter the address of a test
installation, add at least two normal test users (and an administrator, if you
have one) and start the test. It checks whether one user can reach what belongs to
another, shows who can reach what, and lets you approve that state; later scans fail
the release gate if more opens up.

* Users can sign in through a JSON API, a login form, a fixed header or a cookie,
  also with two-factor codes (TOTP). Their details are stored encrypted. Logins
  through an external identity provider or with JavaScript are not supported.
* Every finding says how it is known: **Proven** (the effect was seen), **Tested
  live**, **Traced in code**, or a **Rule match**.
* The test creates data. A target is production unless you say otherwise; there every
  test needs an approval and only reads, unless the approval names `dast_write` or
  `dast_active`. Anything that attacks a public host first needs proof that you control it
  ([ADR-021](docs/adr/ADR-021-live-scan-target-safety.md)).

### Live DAST against a running app

```bash
# 1. Register the live URL for a repo (private IPs need an admin or security lead; loopback is always refused)
curl -X PUT  $API/repositories/$REPO/dast-target -H "Authorization: Bearer $TOKEN" \
     -d '{"target_url":"http://192.168.0.49:3000","allow_private":true}'
# 2. Scan with two test users (bearer_token or cookie) so the multi-role IDOR probe can run
curl -X POST $API/scans/$REPO/dast -H "Authorization: Bearer $TOKEN" -d '{
  "profile":"active","enable_zap":true,"enable_nuclei":true,"enable_schemathesis":true,
  "auth_config":{"bearer_token":"<user A>"}, "secondary_auth_config":{"bearer_token":"<user B>"}}'
```

* ZAP runs in Docker (`ghcr.io/zaproxy/zaproxy:stable`); its work dir lives in
  `~/.fortknoxx/zap-work` (override `FORTKNOXX_ZAP_WORKDIR`) because Docker
  Desktop/Colima only share the home directory. Hard timeout:
  `FORTKNOXX_ZAP_TIMEOUT_SECONDS` (default 1800); the active-scan budget is
  derived from it so a report is always written.
* API endpoints are harvested from the app's JS bundles and fed to both ZAP
  (as seed requests) and the multi-role prober.
* Schemathesis 4.x: install into `backend/.tools/schemathesis` (see
  `scanners/schemathesis_scanner.py`) or set `FORTKNOXX_SCHEMATHESIS_BIN`.
* Nuclei: `brew install nuclei`; templates from `~/nuclei-templates`
  (override `FORTKNOXX_NUCLEI_TEMPLATES`), restricted to the safe allowlist
  in `services/recon_guard.py`. The backend image does not include Nuclei: a
  scan that asks for it there lists it as not run.

---

## 🎯 Usage

### Add a repository

```
POST /api/repositories
{
  "name": "my-app",
  "url": "https://github.com/user/repo",
  "access_token": "ghp_...",
  "branch": "main"
}
```

### Run a scan

```
POST /api/scans/{repo_id}?tier=auto      # default
POST /api/scans/{repo_id}?tier=fast      # secs — Semgrep + Bandit + secrets + linters
POST /api/scans/{repo_id}?tier=deep      # full sweep including ML, DAST, LLM
```

`tier=auto` chooses fast / deep based on `git diff --shortstat HEAD~1` size
(threshold 500 lines). User-disabled scanners stay disabled.

### Inspect findings

```
GET  /api/scans/{repo_id}                      # list scans
GET  /api/findings?repo_id={id}                # per-repo findings
GET  /api/trends/findings?repo_id={id}&days=30 # introduced-per-day series
GET  /api/trends/top-risk?repo_id={id}&limit=20
GET  /api/trends/owners?repo_id={id}
```

### Generate a fix (unified diff, cached)

```
POST /api/autofix
{
  "vulnerability_id": "<finding id>",
  "repo_path": "/tmp/fortknoxx_repos/<repo_id>",
  "provider": "anthropic"
}
```

Returns `{ diff, applies_cleanly, cached, … }`. The UI surfaces an
"Apply fix" button only when `applies_cleanly: true`.

### Export evidence pack (SOC2 / PCI auditors)

```
GET /api/reports/evidence-pack?repo_id={id}&scan_id={id}
```

Streams a ZIP with `manifest.json`, `findings.json`, `summary.md`, and
`scanner_health.json` mapped to SOC2 CC7.1/CC7.2 + PCI 6.5/11.3.

Full Swagger UI: **http://localhost:8000/docs** (start the backend with `FORTKNOXX_API_DOCS=true`)

---

## 🪜 Tiered Scans

`backend/engines/tiers.py` classifies every scanner into one of three sets:

| Set | Scanners | Tier policy |
| --- | --- | --- |
| `FAST_SCANNERS` | Semgrep, Bandit, ESLint, Gitleaks, TruffleHog, ShellCheck, Hadolint, Pylint, Flake8, SQLFluff | runs in fast and deep |
| `DEEP_ONLY_SCANNERS` | Business Logic, LLM, Auth, CodeQL, ZAP DAST, API Fuzzer, Schemathesis, Garak, Promptfoo, Nuclei, Prowler, kube-bench, kube-hunter, SpotBugs, Pyre, Horusec, Snyk | deep only |
| `ALWAYS_ON` | Grype, Trivy, Checkov, OSV, license, CycloneDX | both tiers |

The tier is layered on top of the user's saved settings — if you've
disabled `gosec`, it stays disabled, regardless of tier.

---

## 🧹 Triage Engine

Every scan ends in `services/scan_pipeline/refine.py`, which decides what is
shown as an issue, what goes to **Needs review**, and what is suppressed:

1. **Identify** - one path per file; one finding per vulnerable package and
   advisory, matched through CVE / GHSA / GO- aliases across scanners.
2. **Secrets** - dummy values and names are dropped; name-only matches need
   review; known key formats and random-looking values stay.
3. **Dataflow and reachability** - refuted code findings are suppressed;
   vulnerable Go packages the code never calls need review.
4. **Your decisions** - `.fortknoxx/ignore.yml`, and *Confirm* / *Not an issue*
   from earlier scans. A rule people reject 80% of the time is demoted.
5. **LLM review** - can demote a finding, never delete one. The release gate
   still counts what only the LLM demoted.

Details: [docs/triage.md](docs/triage.md). Labelled accuracy sets that run in
CI: `backend/tests/accuracy/`.

---

## 🛠️ LLM Autofix

`POST /api/autofix` returns a *verified unified diff*, not free-form
prose. The flow:

```
finding ─▶ fingerprint+file_hash cache lookup
       ─▶ LLM call (temperature 0, deterministic prompt)
       ─▶ git apply --check against the cloned repo
       ─▶ persist on success only (no poison cache)
       ─▶ return { diff, applies_cleanly, cached, provider, model }
```

The fingerprint cache means paid-LLM mode amortises to nearly zero cost
across re-scans.

---

## 📈 Risk-Based Reporting

```
risk = severity × reachability × (0.5 + 0.5·EPSS) × asset_criticality
```

* **EPSS** — pulled from FIRST.org's free API, cached 24h per CVE.
* **Reachability** — set by the existing reachability heuristic (or
  `unknown` → 0.4 weight).
* **Asset criticality** — repo tag in `{critical, high, medium, low}`.

Output normalised to 0–100. The dashboard sorts findings by `risk_score`
directly.

`services/blame.py` shells out to `git blame --porcelain` to add
`owner_email` / `owner_name` / `last_modified_unix` to every finding —
no SSO/Slack integration required.

---

## 🧪 Benchmark Harness

```bash
make benchmark                                   # fetch pinned datasets + run all
make benchmark DATASETS=owasp_benchmark          # one dataset
make benchmark SCANNERS=fortknoxx,semgrep        # product vs raw Semgrep
```

| Dataset | Language | Cases | Pinned by | Use |
| --- | --- | --- | --- | --- |
| OWASP Benchmark v1.2 | Java | 2,740 (1,325 safe) | git commit | Precision + recall, Youden |
| NIST Juliet Java 1.3 | Java | 6,105 testcases (bad + good) | archive SHA-256 | Cross-method/file flows |
| SecurityEval | Python | 121 (vulnerable only) | git commit | Recall breadth |

`fetch.sh` pins every dataset so reruns reproduce the published numbers.
Each run writes `benchmarks/results/<timestamp>/<dataset>.{json,md}` and
regenerates `docs/benchmarks/latest.md`. The `fortknoxx` scanner runs the
same code path as production (`engines/sast_config.py`,
`engines/triage/dataflow_gate.py`, `engines/triage/dataflow/detector.py`),
so the numbers describe what users actually get.

---

## 🔭 Observability (OpenTelemetry)

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 make up
```

Auto-instruments every FastAPI request. Use the convenience context
managers from `utils.telemetry` for explicit spans:

```python
from utils.telemetry import scanner_span, llm_span, span

async with scanner_span("semgrep", repo_id=rid):
    await run_semgrep(...)

with llm_span("anthropic", model="claude-opus-4-7", kind="autofix"):
    diff = await orchestrator.generate_completion(...)
```

Point the collector at Tempo / Jaeger for traces, or tee to Prometheus
for metrics. No second instrumentation layer required.

---

## 🏗️ Architecture

```
FortKnoxx/
├── backend/
│   ├── server.py                       # FastAPI app wiring (routes in api/, scans in services/scan_pipeline/)
│   ├── api/
│   │   ├── deps.py                     # DI container
│   │   ├── routes/
│   │   │   ├── scans.py
│   │   │   ├── findings.py
│   │   │   ├── repositories.py
│   │   │   ├── settings.py
│   │   │   ├── reports.py
│   │   │   ├── autofix.py              # v1.1
│   │   │   ├── trends.py               # v1.1 (trends + evidence pack)
│   │   │   └── health.py
│   │   └── schemas/
│   ├── engines/
│   │   ├── triage/                     # v1.1 (dedup + LLM verdict cache + ignore.yml)
│   │   ├── cnapp/                      # v1.1 (code↔cloud correlation)
│   │   ├── tiers.py                    # v1.1 (fast / deep)
│   │   ├── auth_scanner/               # auth mistakes in source (static)
│   │   ├── logic/                      # business-logic flaws (static)
│   │   ├── api_testing/                # live access-control tests + proof protocol
│   │   ├── agent_pentest/              # experimental: model-chosen live tests
│   │   ├── llm_security/               # adversarial LLM testing
│   │   ├── payloads/                   # technology detection for live scans
│   │   └── specialized/                # live probes (GraphQL, multi-role, NoSQL, JWT)
│   ├── scanners/
│   │   ├── zap/                        # v1.1 (config + AF YAML + OpenAPI discovery)
│   │   └── (24 other scanner wrappers)
│   ├── services/
│   │   ├── autofix.py                  # v1.1 (unified-diff fixes, cached)
│   │   ├── risk_score.py               # v1.1 (severity × reach × EPSS × asset)
│   │   ├── blame.py                    # v1.1 (git-blame owner attribution)
│   │   └── (existing services)
│   ├── llm/                            # provider orchestrator + model registry
│   ├── utils/
│   │   └── telemetry.py                # v1.1 (OTel)
│   ├── settings/
│   ├── auth/
│   ├── jobs/
│   ├── reporting/                      # PDF / executive / compliance
│   └── tests/                          # 73 unit tests
├── frontend/
│   ├── Dockerfile                      # v1.1
│   ├── nginx.conf                      # v1.1
│   └── src/
├── benchmarks/                         # v1.1
│   ├── harness/                        # runner + adapters + metrics
│   ├── datasets/                       # gitignored, populated by fetch.sh
│   └── results/                        # gitignored
├── docs/
│   ├── triage.md                       # v1.1
│   ├── scan-tiers.md                   # v1.1
│   ├── autofix.md                      # v1.1
│   ├── reporting.md                    # v1.1
│   ├── cnapp-and-otel.md               # v1.1
│   ├── zap-dast.md                     # v1.1
│   └── benchmarks/                     # latest.md auto-generated
├── docker-compose.yml                  # v1.1
├── Makefile                            # v1.1
├── install_all_scanners.sh
├── start_servers.sh / stop_servers.sh
├── env.sample
└── README.md
```

---

## 🛠️ Development

### Backend

```bash
cd backend
source venv/bin/activate

uvicorn server:app --reload --port 8000

# Tests (CI runs the full suite with a 65% coverage floor)
venv/bin/python -m pytest tests/ -q
FORTKNOXX_CONTRACT=1 venv/bin/python -m pytest tests/contract -q   # real scanner binaries

# Lint + format: CI's ratchet fails on any new violation or unformatted file
ruff check <files> && ruff format <files>
python scripts/ruff_ratchet.py            # what CI runs
python ../scripts/check_file_sizes.py     # 300-line rule (ratchet)
```

### Frontend

```bash
cd frontend
yarn install
yarn start                  # dev
yarn build                  # production
yarn test
```

### Adding a new scanner

1. Add `backend/scanners/<name>_scanner.py` with an async `scan(repo_path)` returning a list of findings.
2. Register the toggle in `backend/settings/models.py` (`enable_<name>: bool`).
3. Classify it in `backend/engines/tiers.py` — exactly one of
   `FAST_SCANNERS`, `DEEP_ONLY_SCANNERS`, or `ALWAYS_ON`.
4. Add a `ScannerSpec` to `services/scan_pipeline/catalog_static.py` (or
   `catalog_runtime.py`) and its aggregator bucket in `collect.AGGREGATION`.
   Raise on crashes; never return `[]` for a failure.
5. Classify it in `engines/feature_tiers.py` and add a contract case in
   `backend/scanner_contracts/cases.py` (known-vulnerable fixture + expected finding).
6. Add a row to `install_all_scanners.sh` and the nightly workflow if it has a CLI dependency.

---

## 🐛 Troubleshooting

### MongoDB connection error

```bash
# macOS
brew services start mongodb-community
# Linux
sudo systemctl start mongod
mongosh --eval "db.adminCommand('ping')"
```

### Scanner not found warnings

```bash
./install_all_scanners.sh
```

### Semgrep crashes / "no runnable Semgrep found"

Semgrep runs from its **own** venv — `/opt/semgrep` in Docker,
`backend/.tools/semgrep` locally (created by `install_all_scanners.sh`) — because
current releases pin OpenTelemetry/mcp/PyJWT versions that conflict with the
backend. The old in-app `semgrep==1.66.0` pin could no longer parse the live
rule registry and every SAST scan silently returned zero results.

```bash
backend/.tools/semgrep/bin/semgrep --version
backend/venv/bin/python -c "import server; print(server._resolve_semgrep())"
```

Override with `FORTKNOXX_SEMGREP_BIN=/path/to/semgrep`. Semgrep failures are
now logged at ERROR level (they used to be swallowed), and a removed registry
pack or a broken local rule file is dropped and retried instead of zeroing the
whole scan.

### Frontend can't reach backend

```bash
lsof -i :8000
docker compose ps          # if using the compose stack
```

### Encryption error after key rotation

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# update ENCRYPTION_MASTER_KEY in .env
mongosh fortknox_db --eval "db.settings.deleteMany({})"
```

### Logs

```bash
tail -f backend/backend.log
docker compose logs -f backend
```

---

## 📝 API Reference

### Auth

Every `/api` route requires an API token except `/api/health` and the runner
endpoints (which use per-runner tokens).

```
Authorization: Bearer <token>    # CLI / CI / MCP clients
POST   /api/auth/session         # {"token": "..."} → HttpOnly session cookie (browser UI)
DELETE /api/auth/session         # sign out
GET    /api/auth/me              # who am I: tenant, role, repositories, permissions
GET    /api/tokens               # admin: issued tokens (never the secret)
POST   /api/tokens               # {"name","role","repo_ids","kind","scopes","ttl_days"} → secret shown once
POST   /api/tokens/{id}/revoke
GET    /api/tenants              # operator tenant's admins only; POST creates one + its first admin token
```

Roles: `admin`, `security_lead` (all repositories), `developer`, `auditor`
(assigned repositories only). `kind: mcp` tokens can never approve, accept
risk or read secrets. Tokens set through environment variables are admins of
the `default` tenant, except `FORTKNOXX_PAT`, which is an agent token.

### Repositories + scans

```
GET    /api/repositories
POST   /api/repositories         # add repo
POST   /api/scans/{repo_id}      # ?tier=fast|deep|auto
GET    /api/scans/{repo_id}      # list scans
GET    /api/scans/detail/{scan_id}
DELETE /api/scans/{scan_id}
```

### Findings + reporting

```
GET  /api/findings?repo_id=…
POST /api/reports/generate                              # legacy JSON/CSV/PDF
GET  /api/reports/evidence-pack?repo_id=…&scan_id=…     # v1.1 SOC2/PCI ZIP
GET  /api/trends/findings?repo_id=…&days=30             # v1.1
GET  /api/trends/top-risk?repo_id=…&limit=20            # v1.1
GET  /api/trends/owners?repo_id=…                       # v1.1
```

### Autofix

```
POST /api/autofix                                       # v1.1
{ "vulnerability_id": "…" }                             # the server makes its own checkout
```

### Settings

```
GET  /api/settings
POST /api/settings/api-keys
GET  /api/settings/scanners        # installed binaries
GET  /api/settings/scanners/config
PUT  /api/settings/scanners
```

Full Swagger UI: **http://localhost:8000/docs** (start the backend with `FORTKNOXX_API_DOCS=true`)

---

## 🤖 What Makes FortKnoxx Different?

### vs Traditional SAST Tools

| Feature | FortKnoxx | Traditional SAST |
| --- | --- | --- |
| SAST false-positive control | ✅ Dataflow verifier, measured on OWASP + Juliet | ⚠ Varies, rarely published |
| Access-control flaws | ✅ Proven on the running application (live tests) | ❌ Limited |
| LLM security | ✅ Dedicated scanner | ❌ Not supported |
| Runtime verification | ✅ Real HTTP probes | ❌ Static only |
| Cross-scanner dedup | ✅ CWE-family fingerprint | ❌ None |
| Triage cache | ✅ One LLM call per fingerprint, ever | ❌ N/A |
| Verified autofix diffs | ✅ `git apply --check` gated | ⚠ Markdown advice |
| Published benchmark numbers | ✅ OWASP Benchmark / NIST Juliet / SecurityEval, reproducible via `make benchmark` | ⚠ Vendor-self-reported |
| Free / OSS | ✅ LLM cost only | ❌ Per-seat pricing |

### vs Wiz / Prisma Cloud / Aqua (CNAPP)

* FortKnoxx isn't a full CNAPP. CNAPP-lite gives you code↔cloud
  correlation and SBOM watch on top of free OSS scanners — most of the
  user-visible Wiz pitch, none of the agent-mesh complexity.
* Best fit when you want one tool that covers SAST + DAST + SCA + IaC
  + container + LLM + cloud-finding-correlation, and you're willing
  to host it yourself.

---

## 💡 Use Cases

1. **Pre-commit / PR security** — `tier=fast` runs in seconds.
2. **CI/CD** — autofix branch suggestions per finding.
3. **Access-control testing** — live tests with two test users; every finding comes with the requests that prove it.
4. **Compliance audits** — `evidence-pack` ZIP for SOC2/PCI.
5. **AI/LLM apps** — dedicated prompt-injection / jailbreak scanner.
6. **Vendor evaluation** — `make benchmark` produces numbers you can compare.

---

## 🤝 Contributing

We welcome contributions! Areas with the highest leverage right now:

1. **Scanner adapters** — anything missing from
   [`backend/scanners/`](backend/scanners). Classify it in `engines/tiers.py`.
2. **CWE family map** — extend
   [`backend/engines/triage/cwe_map.py`](backend/engines/triage/cwe_map.py)
   when scanners surface unmapped CWE IDs.
3. **Benchmark adapters** — new datasets in
   [`benchmarks/harness/ground_truth.py`](benchmarks/harness/ground_truth.py).
4. **AJAX spider tunables** — better SPA detection, framework-specific defaults.

See `docs/` for module-level guides before opening an MR.

---

## 📚 Documentation

- [`docs/triage.md`](docs/triage.md) — fingerprinting, dedup, LLM verdict cache, ignore rules
- [`docs/scan-tiers.md`](docs/scan-tiers.md) — fast vs deep allowlists, auto-resolution
- [`docs/autofix.md`](docs/autofix.md) — unified-diff generation + cache
- [`docs/reporting.md`](docs/reporting.md) — risk score, blame attribution, evidence pack
- [`docs/cnapp-and-otel.md`](docs/cnapp-and-otel.md) — code↔cloud correlation + tracing
- [`docs/zap-dast.md`](docs/zap-dast.md) — ZAP AF YAML, auth, AJAX spider, OpenAPI discovery
- [`docs/benchmarks/`](docs/benchmarks) — published precision/recall/F1 per scanner
- **API Reference** — http://localhost:8000/docs (Swagger, with `FORTKNOXX_API_DOCS=true`)

---

## 🗺️ Roadmap

### v1.1 (current)
- ✅ Docker Compose stack
- ✅ Triage engine with cross-scanner dedup + LLM verdict cache
- ✅ Two-tier (fast / deep / auto) scans
- ✅ LLM autofix returning verified unified diffs
- ✅ OWASP Benchmark / Juliet / SecurityEval / BigVul harness
- ✅ Risk + trends + owner attribution + evidence pack
- ✅ CNAPP-lite (code↔cloud correlation) + OpenTelemetry
- ✅ ZAP DAST overhaul (AF YAML, real auth, AJAX spider, OpenAPI auto-discovery)
- ✅ Brakeman (Ruby/Rails) + njsscan (JS/Node) SAST; CodeQL wired into the main scan
- ✅ Custom in-repo Semgrep pack (`backend/rules/fortknoxx/`) — static LLM/prompt-injection, mass assignment, prototype pollution
- ✅ Deterministic validation gate (7-question triage) over every finding

### Upcoming v1.2
- ⏳ GitHub / GitLab Action with diff-aware PR comments
- ⏳ VS Code extension via the existing MCP server
- ⏳ SBOM watch loop (nightly diff vs Grype CVE feed)
- ⏳ Service split — api-gateway / scan-orchestrator / report-service over a message broker
- ⏳ Reachability filter for SCA findings

### Future v2.0
- 📅 SSO (SAML, OIDC)
- 📅 Active learning loop from user TP/FP feedback
- 📅 Visual threat modeling
- 📅 On-prem hardened deployment

---

## 📄 License

MIT — see [LICENSE](LICENSE).

---

## 🙏 Acknowledgments

- **OWASP** — Benchmark, Top 10, ZAP
- **CodeQL** (GitHub), **Semgrep** (r2c), **Trivy** (Aqua), **Grype** (Anchore), **Nuclei** (ProjectDiscovery), **Gitleaks**, **TruffleHog**, **gosec**, **Bandit**, **Pyre**, **SpotBugs**, **Horusec**, **Snyk**, **Checkov**, **kube-bench**, **kube-hunter**, **Prowler**
- **NIST** — Juliet test suite
- **Lab Datasets** — SecurityEval (s2e-lab), BigVul
- **FIRST.org** — EPSS API
- **OpenTelemetry**, **Anthropic / OpenAI / Google** — LLM APIs
- And every other open-source security tool we wrap

---

**Built with ❤️ for the security community.**

⭐ Star us on GitHub if FortKnoxx helps secure your code!
