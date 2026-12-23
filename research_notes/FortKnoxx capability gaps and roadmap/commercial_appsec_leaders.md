# Commercial AppSec leaders: capability benchmark (state as of December 2026)

Reading note for the report writer: "[docs]" or "[changelog]" or "[paper]" means the page was fetched directly. Most other citations come from search-result summaries of the linked page, not a full read. "(vendor claim)" means not independently verified. Items dated before 2026 are flagged.

## Q1. SAST: cross-file taint, framework modelling, business logic/authz, AI detection, AI fix

### Takeaway
The 2026 pattern across leaders is a hybrid: a deterministic interprocedural taint engine, plus an LLM layer that (a) triages, (b) hunts logic/authz flaws rules cannot express, and (c) fixes and then re-verifies by re-scanning. AI-based logic/IDOR detection is now marketed by Semgrep, Snyk, Endor, GitHub, ZeroPath, DryRun, Corgea and Aikido, but independent proof of its accuracy is thin.

### Cited Findings

Matrix (sources in the bullets below the table)

| Vendor | Cross-file / interprocedural taint | AI detection of logic/authz | AI triage | AI fix |
|---|---|---|---|---|
| Semgrep | Yes; cross-file on full scans only | Multimodal (LLM over Pro Engine dataflow) | Multimodal (ex-Assistant) | Yes (platform) |
| Snyk Code | Interfile for all languages but Ruby | Code Scanning Agent, experimental preview | Priority score | Agent Fix in PRs (GA) |
| GitHub | CodeQL | AI Scan for PRs (GA), advisory only | n/a found | Copilot Autofix + agentic autofix (GA) |
| Checkmarx One | Deterministic engine | LLM layer in hybrid engine | Finding Analysis Engine | Triage and Remediation Assist |
| Veracode | SAST (details not researched) | none found | Risk Manager dedup/prioritise | Veracode Fix |
| SonarQube Adv. Security | Cross-file/function taint | none found | n/a found | AI CodeFix (self-hostable models) |
| Endor Labs | Call-graph based | AI SAST (IDOR, auth bypass) | yes | yes |
| ZeroPath / Corgea / DryRun | LLM-native / behaviour analysis / per-PR context | Primary pitch | yes | ZeroPath yes |
| Aikido | SAST present (engine depth not researched) | AI pentest agents | AutoTriage | AutoFix PRs |

Semgrep
- Cross-function (interprocedural) analysis runs by default; cross-file does NOT run on diff-aware PR/MR scans, only full scans; falls back to single-file above 5 GB memory in cross-file pre-processing or after a 3-hour timeout; a CommonJS export pattern is not tracked [docs] — [Semgrep Pro engine docs](https://docs.semgrep.dev/semgrep-code/semgrep-pro-engine-intro)
- Semgrep Assistant was renamed Semgrep Multimodal (March 2026). Logic-flaw method: Pro Engine taint tracing supplies data paths, an LLM judges missing authorization — [Semgrep blog](https://semgrep.dev/blog/2026/attackers-cant-have-all-the-advantage-introducing-semgrep-multimodal/)
- Vendor claims: up to 8x more true positives and half the false positives than a frontier model alone (baseline apparently Claude Haiku 4.5; FPR 41% vs 19%); customer quotes of 92% IDOR recall, 70% IDOR true positives, 88% precision on IDOR/authz/logic with no published method — [OWASP LA slides, April 2026](https://owaspla.owasp.org/assets/prez/OWASPLA_prez_2026_04_01.pdf)
- "Over 95%" figure is agreement when labelling Semgrep Code findings false positive (triage, not detection) — [Semgrep blog](https://semgrep.dev/blog/2026/attackers-cant-have-all-the-advantage-introducing-semgrep-multimodal/)
- Custom Workflows were introduced in 2026 — [Semgrep blog](https://semgrep.dev/blog/2026/introducing-semgrep-custom-workflows/) (not opened)

Snyk
- Docs state interfile analysis covers every Snyk Code language except Ruby — [Snyk Code docs](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code)
- Evo Agentic AppSec (October 15, 2026): a Code Scanning Agent adds frontier-model reasoning to static analysis for flaws such as broken access control; experimental preview for selected customers — [BusinessWire](https://www.businesswire.com/news/home/20261015959978/en/Snyk-Launches-Evo-Agentic-AppSec-Redefining-Traditional-AppSec-With-a-Team-of-Security-Agents)
- Agent Fix in PRs GA (August 2026); Remediation Agent (autonomous fix PRs for SCA and SAST) Early Access; framework/library models are added monthly (e.g. kong-pdk, BigQuery, Java mass assignment rule, Ruby SSRF rule); import resolution uses go.mod and tsconfig.json; COBOL GA [docs] — [Snyk What's New](https://docs.snyk.io/whats-new)
- Fix accuracy is inconsistently stated by the vendor (80% vs 85%); an older docs page says multi-file fixes were not handled (possibly out of date) — [Snyk fix docs](https://docs.snyk.io/scan-using-snyk/snyk-code/exploring-and-working-with-snyk-code-results-in-the-web-ui/fix-code-issues-automatically-with-deepcode-ai-fix-suggestions); [Snyk blog](https://snyk.io/blog/ai-code-security-snyk-autofix-deepcode-ai/)

GitHub Advanced Security
- Copilot Autofix gives a single suggested change per alert. Agentic autofix explores beyond the affected file, generates, validates by re-running CodeQL (default `code-scanning` suite only; cannot validate custom, security-extended or third-party queries) and opens a PR [docs] — [GitHub docs](https://docs.github.com/en/code-security/concepts/code-scanning/copilot-autofix-for-code-scanning)
- Agentic autofix GA October 15, 2026 — [GitHub changelog](https://blog.github.com/changelog/2026-10-15-agentic-autofix-for-code-scanning-alerts-general-availability/)
- "AI Scan for pull requests" GA October 15, 2026: AI detection for languages CodeQL does not cover (PHP, Shell, Terraform, Dockerfile, JSP, Blazor and others); labelled "AI"; findings are advisory and cannot block merges; no Copilot licence needed; billed in Code Security AI Credits; does not run on fork or Dependabot PRs [changelog] — [GitHub changelog](https://blog.github.com/changelog/2026-10-15-ai-scan-for-pull-requests-generally-available/)

Checkmarx One
- Hybrid SAST engine (June 15, 2026): deterministic rules + purpose-tuned LLM + Finding Analysis Engine for triage/validation. Vendor tests on 7 production codebases: F1 0.64 vs 0.20 average for alternatives, 60% fewer false positives — [Checkmarx press release](https://checkmarx.com/press-releases/checkmarx-one-achieves-industrys-highest-scanning-fidelity-outperforming-both-legacy-tools-and-ai-models/). SD Times reports F1 0.499 for the engine and differs on availability (GA vs early access) — [SD Times](https://sdtimes.com/appsec/checkmarx-unveils-next-generation-sast-engine-with-hybrid-ai-architecture/)
- Acquired Tromzo (December 2025) for agentic triage/remediation; Developer Assist gives live guidance in IDEs such as Cursor and Windsurf — [BusinessWire](https://www.businesswire.com/news/home/20251209823913/en)

Veracode
- Veracode Fix extended to SCA (March 2026), with multi-file PRs — [directory listing](https://cybersecurityaitools.com/tools/veracode/) (secondary)

SonarQube (Server 2026.5 LTA)
- Advanced Security taint engine follows user data across files and functions; C/C++ taint for command injection and path traversal; SCA function reachability (Java, C#; Python listed by one source and not another); on-prem model-agnostic AI CodeFix since 2026.1; Bedrock/Azure/self-hosted (Ollama, vLLM) model options; agent-time verification and a "Sonar way for Agentic AI" quality gate — [Sonar blog](https://www.sonarsource.com/blog/sonarqube-server-2026-5-lta/); [Community announcement](https://community.sonarsource.com/t/sonarqube-server-2026-5-lta/189075)

Endor Labs
- AI SAST targets IDOR, auth bypass, broken access control, pairing LLM reasoning with call-graph/reachability analysis; vendor claims on 8 projects: 192 true vulnerabilities, 2.6x Claude Code and 3.5x Codex, up to 95% fewer false positives; no precision/recall found — [Endor blog](https://www.endorlabs.com/learn/introducing-ai-sast-that-thinks-like-a-security-engineer); [Endor AI SAST](https://www.endorlabs.com/use-case/ai-sast). Launch post date conflicts with other pages citing a June 2026 GA.

AI-native: ZeroPath, Corgea, DryRun
- ZeroPath: LLM-performed detection; claims IDOR, authn/authz bypass, prompt injection — [Zeltser RSAC 2026 profile](https://zeltser.com/media/rsac-2026-sandbox/zeropath); one review found no published detection rate — [AppSecSanta](https://appsecsanta.com/zeropath)
- Corgea: CodeIQ analyses application behaviour, not only syntax; logic-flaw claims thinly verified — [sekin.in review](https://sekin.in/is-corgea-worth-it-features-known-limits-and-pricing-gaps/) (low-quality source)
- DryRun: per-PR context-aware analysis; Natural Language Code Policies (plain-English custom rules enforced per PR) — [DryRun blog](https://www.dryrun.security/blog); vendor 2025 report claims 88% of seeded vulnerabilities, ahead of five tools, mostly on logic/authz — [DryRun SAST Accuracy Report](https://www.dryrun.security/sast-accuracy-report) (2025, older; vendor-run)

Aikido
- AutoTriage (false-positive filter using reachability and environment context, user-supplied context added April 2026), AutoFix PRs across SAST/SCA/IaC/container/pentest findings, AI pentest agents that try to prove exploitability (billed separately) — [AppSecSanta review](https://appsecsanta.com/aikido); [Aikido pricing](https://www.aikido.dev/pricing)

### Inferences
- Table stakes for a benchmark: interprocedural taint; cross-file taint; ongoing framework source/sink models; AI triage; AI fix that opens a PR AND re-scans to verify; a logic/IDOR detector that combines dataflow facts with an LLM.
- An opening for a self-hosted tool: Semgrep drops cross-file analysis on PR scans and GitHub AI Scan is advisory-only; incremental cross-file analysis on PRs and evidence-gated AI findings are real differentiators.
- A platform built on Semgrep CE does not get Pro cross-file analysis, so it must supply that itself (own dataflow engine, CodeQL subject to its licence terms, or an alternative engine). CodeQL licensing was not researched here.
- The repeated design is "deterministic evidence in, LLM judgement, deterministic verification out".

### Gaps
- Veracode SAST depth/framework coverage and Checkmarx query customisation were not researched.
- Snyk Code custom rule support not confirmed.
- No vendor publishes a comparable framework-model inventory.
- No independent head-to-head test of logic/authz detection among commercial tools found.

## Q2. SCA and supply chain: reachability, malicious packages, upgrade impact, SBOM/VEX, base images

### Takeaway
Function-level reachability, malicious-package blocking at install time, upgrade-breakage analysis, SBOM plus VEX, and base-image recommendations are all standard among leaders; language coverage and advisory function mapping are what separate them.

### Cited Findings

| Capability | Who | Notes |
|---|---|---|
| Function-level static reachability | Endor, Snyk, Semgrep, SonarQube | Coverage differs by language |
| Runtime reachability (eBPF) | Oligo | Production only |
| Container reachability / exposure | Aikido | Added April 2026 |
| Malicious packages | Socket, Endor, Aikido (Intel + Safe Chain), Veracode Package Firewall (ex-Phylum), Semgrep Guardian | |
| Upgrade impact / breakage | Endor | |
| VEX from reachability | Socket, Endor | |
| Base image recommendation / autofix | Snyk, Docker Scout, Aikido | |

- Endor function-level reachability: Java, JavaScript, Python, Go, Kotlin, .NET, Rust (another source adds Scala, Ruby); "92% noise reduction" is Endor's claim — [AppSecSanta comparison](https://appsecsanta.com/endor-labs-vs-snyk)
- Snyk function-level: Java, JavaScript/TypeScript, Python as of October 2026, C# early access — [Endor comparison page](https://www.endorlabs.com/learn/snyk-alternatives) (competitor account)
- Semgrep reachability is function-level and rule-based; sources say direct dependencies only and possibly Enterprise tier (unconfirmed) — [Konvu](https://konvu.com/compare/sca-vs-sast)
- Oligo uses eBPF to show which vulnerable libraries actually execute in production — [Enclave reachability comparison](https://enclave.ai/compare/reachability-analysis-tools)
- Function-level methods depend on advisories naming affected functions; one source says only about 2% of public advisories do (unverified), so vendors maintain their own mappings — [Enclave](https://enclave.ai/compare/reachability-analysis-tools)
- Socket reports detecting 639 malicious @antv versions, median under 7 minutes from publish (May 2026, vendor claim) — [Socket](https://socket.dev/glossary/malware-detection) (attribution via search summary; verify)
- Endor malware pipeline: 150+ signals plus human review (vendor claim); upgrade-path breakage analysis before merge — [Endor vs Socket](https://www.endorlabs.com/lp/socket); CLI changelog notes signature-level breaking change detection for Python — [endorctl changelog](https://docs.endorlabs.com/developers-api/cli/changelog)
- Socket builds VEX from reachability; VEX cannot cover malware (no CVE) — [Socket VEX glossary](https://socket.dev/glossary/vex)
- Veracode Package Firewall blocks malicious packages at intake, built on Phylum technology — [directory listing](https://cybersecurityaitools.com/tools/veracode/) (secondary)
- Aikido Intel: in-house malware/vulnerability feed with Safe Chain install-time protection — [AppSecSanta](https://appsecsanta.com/aikido)
- Snyk Container offers tiered base-image recommendations (patch, minor, major) — [aicodereview guide](https://aicodereview.cc/blog/snyk-docker/); Docker Scout proposes base bumps; Aikido offers backport-patched hardened images and Dockerfile autofix — [Aikido blog](https://www.aikido.dev/blog/why-updating-container-base-images-is-so-hard-and-how-to-make-it-easier)
- OWASP Top 10:2025 A03 "Software Supply Chain Failures" extends to build tooling, CI/CD, artifact storage and signing — [patrowl](https://patrowl.io/en/blog/owasp-top-10-2025-what-s-changed-and-the-2026-data)

### Inferences
- An orchestrator using Trivy inherits package-level matching only. Function-level reachability, a malicious-package feed (public OSV "MAL-" data is a candidate starting point), upgrade-breakage analysis and reachability-derived VEX are likely the largest SCA gaps.
- Call-graph reachability and SAST dataflow can share infrastructure.

### Gaps
- Backslash reachability: no information returned. Phylum as a standalone product: now part of Veracode; no separate data.
- No independent test of reachability, malware detection, or upgrade-impact accuracy.
- OSV MAL- feed suitability was not researched (the inference above is from background knowledge).

## Q3. DAST and API security

### Takeaway
Leaders differentiate on authenticated scanning (recorded logins, MFA/TOTP, browser login), multi-user BOLA/BFLA testing, proof-based verification, and API discovery from code, gateways and traffic; all are now adding AI to login recording and exploit verification.

### Cited Findings

| Capability | Examples |
|---|---|
| Multi-user BOLA/tenant-isolation testing | Escape, StackHawk, Akto (claimed) |
| Proof-based exploit confirmation | Invicti; Burp AI exploitability check; Aikido AI pentest |
| Recorded login with MFA | Burp Suite DAST, Snyk API & Web, Escape |
| API discovery from code | StackHawk, Escape |
| Discovery from gateways | Burp (AWS, Azure APIM, Apigee) |
| Discovery from traffic / runtime protection | Salt, Akamai (ex-Noname), Akto |
| Contract-first audit | 42Crunch |

- Escape multi-user testing: replays main-user requests with other users' credentials and probes discovered object IDs; needs at least two users; covers BOLA, tenant isolation, privilege escalation; crawling runs under the main user [docs summary] — [Escape docs](https://docs.escape.tech/documentation/dast/multi-user-testing/?h=multi)
- Escape learns data relationships from live responses; 140+ attack scenarios for REST/GraphQL (vendor claim); generates OpenAPI from source; DAST limited to REST and GraphQL — [Escape vs StackHawk](https://escape.tech/blog/escape-vs-stackhawk/); [Ostorlab comparison](https://blog.ostorlab.co/best-api-security-testing-tools-2026.html)
- StackHawk: developer-focused, ZAP-based, API discovery from repositories, BOLA/BFLA tests — [Checkmarx DAST roundup](https://checkmarx.com/learn/dast/top-8-dast-providers-with-ci-cd-integration/) (competitor)
- Invicti: proof-based scanning safely exploits to evidence findings; 99.98% accuracy is vendor claim; proof applies to classes such as SQL and command injection, not necessarily BOLA — [Checkmarx roundup](https://checkmarx.com/learn/dast/top-8-dast-providers-with-ci-cd-integration/); [AppSecSanta DAST list](https://appsecsanta.com/dast-tools)
- Bright: under 3% false positives (vendor claim); HAR import — [AppSecSanta DAST list](https://appsecsanta.com/dast-tools)
- Burp Suite DAST 2026: TOTP MFA in recorded logins and passkey support (2026.3); AI-generated login recordings and AI verification of exploitability; MCP server and Burp AI purchasable for Cloud (2026.8.2); GraphQL by URL (2026.2); gateway discovery (2026.3, 2026.5) — [PortSwigger AI docs](https://portswigger.net/burp/documentation/dast/user-guide/using-ai/burp-ai); [2026.3](https://portswigger.net/burp/releases/dast-2026-3); [2026.5](https://portswigger.net/burp/releases/dast-2026-5); [2026.8.2](https://portswigger.net/burp/releases/dast-2026-8-2); [release index](https://portswigger.net/burp/releases)
- Snyk API & Web (November 2026): browser login with 2FA for API targets and scanning without a schema file both out of Early Access; Bruno collections as target source (July 2026); coverage report [docs] — [Snyk What's New](https://docs.snyk.io/whats-new)
- Akto: open source, 1,000+ tests, discovery from traffic (roundup) — [AppSecSanta API guide](https://appsecsanta.com/api-security-tools/api-security-testing-guide)
- Salt: runtime baselines from observed traffic; 42Crunch: OpenAPI audit with 100-point score and 300+ checks, separate scan and protect stages — [itechguides](https://www.itechguides.com/salt-security-vs-42crunch/) (secondary)
- Schemathesis and RESTler are recommended open-source options for schema-based fuzzing — [techbloat guide](https://www.techbloat.com/api-security-testing-tools-ranked-by-job-planning-guide.html) (low-quality source)

### Inferences
- For a ZAP/Nuclei orchestrator: the gaps to check are recorded/scripted login with TOTP and session health checks, SPA browser crawling, two-or-more-identity BOLA/BFLA replay, schema import and schema generation from code, proof/evidence per DAST finding, coverage reporting, and SAST-to-DAST correlation.
- Multi-identity replay is a deterministic, self-hostable technique with high value relative to effort.

### Gaps
- No independent head-to-head on BOLA detection or SPA crawl coverage.
- Akamai/Noname, Akto and 42Crunch BOLA test generation mechanics not confirmed from vendor docs.

## Q4. ASPM and prioritisation

### Takeaway
ASPM value is correlation and deduplication across tools, risk scoring that combines reachability, exploit intelligence (KEV, EPSS), internet exposure and asset criticality, then ownership routing with SLAs and two-way ticket sync.

### Cited Findings
- Apiiro: strength in code/architecture analysis, runtime a smaller role; Cycode: native scanners plus pipeline coverage, graph-based reachability filtering; OX: pipeline/supply-chain focus with Pipeline BOM; Wiz: cloud exposure and attack-path context from its security graph, without function-level runtime reachability per one comparison — [guptadeepak comparison](https://guptadeepak.com/tools/top-5-aspm-platforms-2026/); [AppSecSanta ASPM list](https://appsecsanta.com/aspm-tools)
- Wiz's ASPM capability came via the Dazz acquisition — [Orca guide](https://orca.security/resources/blog/best-aspm-tools/) (competitor)
- ArmorCode: correlation beyond deterministic matching (CVE, signature, location); weighs KEV, EPSS-style probability, public exploits, internet exposure, asset criticality; no-code rules create Jira/ServiceNow tickets with assignee and due date from owner and severity; SLA breach triggers; two-way ticket sync — [AppSecSanta ArmorCode review](https://appsecsanta.com/armorcode); [securecoding comparison](https://www.securecoding.com/compare/armorcode-vs-phoenix-security/)
- Black Duck Polaris offers risk scoring and intake from 50+ third-party tools; Veracode Risk Manager merges duplicates and ranks by business impact — [Black Duck announcement, Oct 2025](https://news.blackduck.com/2025-10-14-Black-Duck-Named-a-Leader-in-the-2025-Gartner-R-Magic-Quadrant-TM-for-Application-Security-Testing-for-Eighth-Consecutive-Time); [Veracode briefing](https://www.veracode.com/blog/ciso-executive-briefing-application-risk-management-june-17-2026/)

### Inferences
- A self-hosted multi-scanner platform is structurally an ASPM. Benchmark items: cross-tool fingerprint dedup, KEV+EPSS enrichment, reachability and exposure as score inputs, asset/repo criticality, owner from CODEOWNERS/git blame, SLA clocks, two-way Jira sync, third-party SARIF ingestion.
- KEV and EPSS are public feeds, so this is achievable without a vendor.

### Gaps
- Phoenix and Legit not researched in detail. No vendor primary docs fetched for Apiiro, Cycode, OX, Wiz or ArmorCode; treat this section as lower confidence.

## Q5. AI features now standard

### Takeaway
By late 2026, AI triage, AI fix PRs, AI PR review, in-agent scanning via MCP/hooks, and AI-BOM/LLM testing are all commercially shipping; the newest frontier is autonomous offensive testing and agent-generated-code guardrails.

### Cited Findings
- Triage/fix accuracy quotes (all vendor claims): Semgrep over 95% triage agreement ([Semgrep](https://semgrep.dev/blog/2026/attackers-cant-have-all-the-advantage-introducing-semgrep-multimodal/)); Aikido 95% noise reduction, elsewhere 90% ([AppSecSanta](https://appsecsanta.com/aikido)); Endor up to 95% ([Endor](https://www.endorlabs.com/use-case/ai-sast)); Snyk Evo Remediation 90% mergeable fixes vs 59.6% LLM-only on its own VulnBump benchmark, dependency fixes ([BusinessWire](https://www.businesswire.com/news/home/20261015959978/en/Snyk-Launches-Evo-Agentic-AppSec-Redefining-Traditional-AppSec-With-a-Team-of-Security-Agents))
- Semgrep Guardian (June 2026): MCP server + hooks + skills; scans each file a coding agent writes and forces rewrite until clean; covers code, malicious dependencies, secrets; Cursor, Claude Code, Copilot, VS Code, Windsurf, Kiro — [Semgrep blog](https://semgrep.dev/blog/2026/introducing-semgrep-guardian-real-time-security-for-ai-written-code/)
- Endor AURI MCP server: free developer edition, SAST, SCA, secrets, malware, local results — [Endor developer page](https://www.endorlabs.com/platform/developer)
- Snyk: Evo MCP Server GA; `snyk aibom` for Python, Java, JavaScript, Go producing CycloneDX 1.6, with policy tests — [Snyk What's New](https://docs.snyk.io/whats-new); Evo Continuous Offensive Security (AI pentest and agent red teaming) GA and MCP server risk analysis in AI-BOM (August 2026) — [Snyk news](https://snyk.io/news/snyk-launches-evo-continuous-offensive-security/)
- Burp DAST scans MCP servers over Streamable HTTP — [PortSwigger releases](https://portswigger.net/burp/releases)
- LLM app testing open source: promptfoo (OWASP LLM preset), garak (0.17.0, Sept 2026), PyRIT, DeepTeam, Giskard; supply chain and poisoning are weakly covered by black-box tests — [coverage matrix](https://github.com/fevziegeyurtsevenler/redteam-coverage-matrix); [promptfoo docs](https://www.promptfoo.dev/docs/red-team/owasp-llm-top-10/)
- A very recent blog describes a 2026 edition of the OWASP LLM Top 10 with reordered IDs (not confirmed against OWASP) — [DEV post](https://dev.to/humanbound_ai/how-to-test-your-llm-app-against-the-owasp-top-10-2026-list-2025-ids-499e)
- Securing AI-generated code context: Veracode 2026 GenAI report (July) found a 56% average security pass rate across 100+ models, flat year over year (an October update reportedly says 62%, unverified) — [SD Times](https://sdtimes.com/agentic-security/veracode-finds-ai-generated-code-security-has-barely-improved-since-last-year/); DryRun found 26 of 30 AI-agent PRs had a vulnerability (March 2026, vendor) — [Help Net Security](https://www.helpnetsecurity.com/2026/03/13/claude-code-openai-codex-google-gemini-ai-coding-agent-security/)

### Inferences
- Benchmark items: triage with recorded rationale and measured accuracy on a labelled set; fix verified by re-scan (and tests) before PR; MCP server that agents call plus write-time hooks; AI-BOM export (CycloneDX); LLM red-team mapped to OWASP LLM Top 10 with versioned IDs; natural-language custom policies.
- Publishing the platform's own measured precision/recall would differentiate it, since vendor figures are non-comparable.

### Gaps
- Code-review products (CodeRabbit etc.) out of scope/not researched.
- No independent benchmark of AI autofix merge rates.

## Q6. Developer workflow, governance, compliance, analyst differentiators

### Takeaway
PR checks with inline comments and autofix, IDE/agent integration, CLI, policy gates, ticketing and framework coverage are baseline; analysts single out AI assistance, risk prioritisation, language/framework coverage, policy management and roadmap.

### Cited Findings
- Semgrep platform: PR checks for GitHub, GitLab, Bitbucket, Azure; routing to Jira — [Semgrep](https://semgrep.dev/)
- GitHub AI findings appear inline alongside CodeQL but cannot be used in ruleset merge gates [changelog] — [GitHub](https://blog.github.com/changelog/2026-10-15-ai-scan-for-pull-requests-generally-available/)
- Snyk: PR check usage/performance report GA (May 2026), export API, secrets PR checks, automatic closure of obsolete fix PRs (early access), remediation campaigns [docs] — [Snyk What's New](https://docs.snyk.io/whats-new)
- SonarQube: quality gates including an agentic-AI gate — [Sonar blog](https://www.sonarsource.com/blog/sonarqube-server-2026-5-lta/)
- Gartner MQ for AST 2025 (dated October 2025, more than a year old): 16 vendors; Leaders confirmed include Black Duck, Veracode, OpenText (list incomplete); themes are AI, modern app design and supply chain risk — [Black Duck report page](https://www.blackduck.com/resources/analyst-reports/gartner-magic-quadrant-appsec.html); [OpenText](https://blogs.opentext.com/2025-gartner-magic-quadrant-for-application-security-testing-opentext-named-a-leader-11-years-running/)
- Forrester Wave SAST Q3 2025 (older than a year): 10 vendors; Leaders include Checkmarx, Veracode, Snyk (list may be incomplete); scored areas include risk prioritisation, language/framework coverage, policy management, AI tooling, roadmap — [SecurityBrief](https://securitybrief.co.uk/story/checkmarx-named-leader-in-forrester-wave-for-sast-ai-tools); [Snyk](https://snyk.io/blog/snyk-named-a-leader-in-the-2025-forrester-sast-wave-sast-solutions-q3-2025/)
- OWASP Top 10:2025: Broken Access Control (now includes SSRF), Security Misconfiguration, Software Supply Chain Failures, Cryptographic Failures, Injection, Insecure Design, Authentication Failures, Software or Data Integrity Failures, Security Logging and Alerting Failures, Mishandling of Exceptional Conditions — [patrowl](https://patrowl.io/en/blog/owasp-top-10-2025-what-s-changed-and-the-2026-data) (secondary)
- ASVS 5.0 (May 2025) has 345 requirements in three levels; PCI DSS v4.0.1 6.2.4 requires protection of bespoke software against injection, business logic and access control attacks — [previty](https://previty.de/en/blog/owasp-top-10-2025) (attribution via search summary; verify against OWASP/PCI SSC)

### Inferences
- Baseline workflow checklist: diff-aware PR scan with inline comments and merge gate, IDE plugin, CLI, pre-commit hook, policy as code, Jira/Slack, SSO/SAML, RBAC, audit log, exportable SARIF/SBOM/VEX, compliance mapping (OWASP Top 10:2025, ASVS 5.0, PCI DSS 4.0.1, SOC 2 evidence). Several of these (SSO, pre-commit, compliance report packs) are industry expectation from background knowledge and were not confirmed per vendor in this research.

### Gaps
- Per-vendor SSO/RBAC, IDE plugin, pre-commit and compliance report features were not verified.
- Gartner's per-vendor strengths/cautions and any 2026 MQ edition were not found. No 2026 Forrester SCA Wave found (latest seen Q4 2024).

## Q7. Published accuracy numbers

### Takeaway
There is no rigorous independent head-to-head of commercial tools. The most useful neutral-ish data: rule-based SAST scores very low recall on real vulnerable apps, LLM and hybrid scanners score much higher, and OWASP Benchmark figures are mostly vendor self-runs on synthetic code.

### Cited Findings
RealVuln v1 (26 intentionally vulnerable Python repos, 796 labelled entries; authors are founders of Kolega Labs, whose scanner tops F3 — conflict of interest) [paper] — [arXiv 2604.13764](https://arxiv.org/html/2604.13764)

| Scanner | Precision | Recall | F1 | F3 |
|---|---|---|---|---|
| Kolega.Dev | 0.388 | 0.809 | 52.4 | 73.0 |
| Claude Sonnet 4.6 | 0.785 | 0.498 | 60.9 | 51.7 |
| Gemini 3.1 Pro | 0.774 | 0.491 | 60.1 | 51.0 |
| Claude Haiku 4.5 | 0.748 | 0.352 | 47.9 | 37.2 |
| Semgrep | 0.205 | 0.175 | 18.9 | 17.7 |
| Snyk Code | 0.282 | 0.167 | 21.0 | 17.4 |
| SonarQube | 0.611 | 0.065 | 11.8 | 7.1 |

- Later leaderboard (v3.1, Sept 2026; 140 Python and JS/TS repos, 4,418 findings, 33 scanners): best F3 86.4 security-specialised, 80.0 general LLM, 23.1 rule-based — [realvuln.com](https://realvuln.com/); the site's paper page uses F2 and differs from arXiv — [paper page](https://realvuln.com/paper.html)
- Arxiv January 2026 false-positive filtering study: share of non-vulnerable benchmark cases flagged: CodeQL 68.2%, Semgrep 74.8%, SonarQube 94.6% — [arXiv 2601.22952](https://arxiv.org/pdf/2601.22952)
- OWASP Benchmark Java v1.2 self-reported: Cycode 93.75% TPR / 2.12% FPR; Xygeni 100% / 16.7%; FindSecBugs 1.4.6 (old) 96.84% / 57.74%; vendor runs, synthetic short test cases — [Security Boulevard (Cycode)](https://securityboulevard.com/2026/09/what-benchmark-data-says-about-deterministic-sast-and-agentic-code-scanning/); [Cyfendo](https://cyfendo.com/benchmarks)
- Snyk OWASP Benchmark 97.18% TPR / 34.55% FPR, relayed from a competitor; Checkmarx older engine 36.3% FPR — [Tech Insider](https://tech-insider.org/snyk-vs-checkmarx-vs-sonarqube-sast-2026/) (low confidence)
- Corgea single-repo test: Snyk Code 79% precision, 55% recall (vendor testing competitor) — [Corgea](https://corgea.com/learn/best-sast-tools)

### Inferences
- A self-hosted platform should publish its own results on OWASP Benchmark (regression signal only) plus a RealVuln-style real-app corpus (more meaningful), reporting precision and recall per category.
- The RealVuln gap between Semgrep (recall 0.175) and LLM scanners (about 0.5) suggests that an LLM detection pass, followed by deterministic verification, is the largest recall lever for an orchestrator that currently relies on rule engines. This rests on a Python teaching-app corpus and should not be generalised too far.

### Gaps
- No RealVuln numbers for Checkmarx, Veracode, CodeQL or Semgrep Multimodal/Pro found.
- Conflicting secondary figures (e.g. sanj.dev's 5/8/12% FPR citing an unnamed study) were discarded.
