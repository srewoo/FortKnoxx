# Open-source application-security, cybersecurity and red-team repositories (state as of 2026-12-23)

## What is on the GitHub topic pages and what is trending in 2025-2026?

### Takeaway
The largest movement is toward LLM agents: autonomous exploit-validating pentesters (Strix, Shannon, PentAGI, ARTEX), agentic code-audit "skills"/harnesses (Cloudflare, OpenAI, Google, Anthropic), and security scanners for AI agents, MCP servers and skills. Classic scanners remain heavily starred but are no longer where the growth is.

### Cited Findings
Star counts, licences and last-push dates below come from the GitHub REST API on 2026-12-23; each repo link is the source.

- Topic `cybersecurity` page top entries include [strix](https://github.com/usestrix/strix) 81.8k, [shannon](https://github.com/KeygraphHQ/shannon) 55.1k, [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) 38k, SafeLine 23.7k, [Decepticon](https://github.com/BitterSecurity/Decepticon) 22.7k, SWE-agent 21k, Wazuh 18.4k, CrowdSec 16.3k — [topic page](https://github.com/topics/cybersecurity)
- Topic `application-security` top entries include [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) 40.4k, OWASP CheatSheetSeries 34.6k, SafeLine, [openai/codex-security](https://github.com/openai/codex-security) 14.9k, Juice Shop, WSTG, [open-suite](https://github.com/open-web-security/open-suite) 3.3k (AGPL, proxy + ZAP-based scanner), [google/mantis](https://github.com/google/mantis) 3k — [topic page](https://github.com/topics/application-security)
- Topic `red-team` top entries include [ARTEX](https://github.com/BaaRai/ARTEX) 49.9k (created 2026-10, AGPL-3.0), Claude-BugHunter, Sliver, Caldera, [PyRIT](https://github.com/microsoft/PyRIT) 5.4k; much of this topic is C2/post-exploitation and OSINT, not app-flaw detection — [topic page](https://github.com/topics/red-team)
- Most-starred new (created after 2025-06) security repos: Strix, Shannon, ARTEX, Anthropic-Cybersecurity-Skills, codex-security, [anthropics/defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) 8.1k — [GitHub search API](https://api.github.com/search/repositories?q=topic:security+created:%3E2025-06-01&sort=stars)
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) has 89.7k stars (MIT), the largest of the new code-audit projects.
- `sast` topic leaders: Semgrep 18.4k, [DeepAudit](https://github.com/lintsinghua/DeepAudit) 7.5k (AGPL; multi-agent audit with sandboxed PoC verification), [OpenHack](https://github.com/openhackai/OpenHack) 5.1k (AGPL), mantis, Bearer, [OpenAnt](https://github.com/knostic/OpenAnt) 828 (Apache-2.0, LLM discovery), [idorbite](https://github.com/zuhairhalawa/idorbite) 856 (MIT; static sibling-handler IDOR/BOLA gaps in JS), [skylos](https://github.com/duriantaco/skylos) 967 (PR gate for AI-agent changes) — [GitHub search API, topic:sast](https://api.github.com/search/repositories?q=topic:sast&sort=stars)
- `llm-security`/`ai-security`/`mcp-security`/`supply-chain-security` leaders include [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) 30.4k, [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) 8k, Giskard 6k, [perplexityai/bumblebee](https://github.com/perplexityai/bumblebee) 5.2k (developer-endpoint package/extension inventory) — [GitHub search API, topic:supply-chain-security](https://api.github.com/search/repositories?q=topic:supply-chain-security&sort=stars)
- A third-party roundup also reports security-audit-skill, ARTEX, codex-security, SkillSpector and Ghidra trending in Oct-Nov 2026 — [coddykit](https://www.coddykit.com/blog/github-trending-november-2026-from-a-40k-star-ai-engineering-hub-to-a-6k-star-ai-5130014), [analyticsvidhya](https://www.analyticsvidhya.com/blog/2026/11/top-github-repositories-november-2026/)

Maintenance warnings (important for a platform that shells out to tools):
- Archived: [tenable/terrascan](https://github.com/tenable/terrascan), [google/oss-fuzz-gen](https://github.com/google/oss-fuzz-gen), [aliasrobotics/cai](https://github.com/aliasrobotics/cai), [praetorian-inc/noseyparker](https://github.com/praetorian-inc/noseyparker), [protectai/llm-guard](https://github.com/protectai/llm-guard), [nodejsscan](https://github.com/ajinabraham/nodejsscan) (the web UI; [njsscan](https://github.com/ajinabraham/njsscan) itself is still pushed, 2026-10), [opengrep-rules](https://github.com/opengrep/opengrep-rules).
- [kube-hunter](https://github.com/aquasecurity/kube-hunter), already integrated in the platform, has had no push since 2024-03-19.

### Inferences
- Treat "AI agent security" (skills, MCP, agent configs in a repo) as a new scan target class, not only LLM prompt red-teaming (which Garak/Promptfoo already cover).
- Retire or replace kube-hunter (Kubescape or Trivy k8s cover similar ground).
- Very high star counts on 2026 AI repos grow fast and are a weak quality signal.

### Gaps
- No December-2026 security-specific trending list was found; github.com/trending was not scraped.
- Topic pages show only the first 20 repos.

## Autonomous AI pentest agents: what they do, how they validate, what they report

### Takeaway
The credible ones share one design: run against a live target in a Docker sandbox and report only findings with a reproducible proof of concept. Reported XBOW scores are 96-98% but are self-reported and not comparable; independent real-world numbers are far lower.

### Cited Findings
| Project | Stars / licence | What it does / validation | Reported results |
|---|---|---|---|
| [Strix](https://github.com/usestrix/strix) | 81.8k / Apache-2.0 | Multi-agent; recon to exploitation; "validate them through actual proofs-of-concept"; `strix -n` headless mode exits non-zero on findings; can target local code dir or URL; auto-fix; needs Docker + LLM key ([README](https://github.com/usestrix/strix#readme)) | Ships an XBOW (104 challenges) harness in [usestrix/benchmarks](https://github.com/usestrix/benchmarks); score not read |
| [Shannon](https://github.com/KeygraphHQ/shannon) | 55.1k / AGPL-3.0 | White-box: reads source, then exploits running web app/API with browser + CLI; "No exploit, no report"; emits PDF, Markdown, JSON, SARIF 2.1.0; 1-1.5 h per run; covers injection, XSS, SSRF, authn, authz ([README](https://github.com/KeygraphHQ/shannon#readme)) | 100/104 (96.15%) on a modified hint-free white-box XBOW; Keygraph says not comparable to black-box numbers ([AppSecSanta](https://appsecsanta.com/research/ai-pentesting-agents-2026)) |
| [PentAGI](https://github.com/vxcontrol/pentagi) | 36.8k / MIT (check EULA on images) | Self-hosted multi-agent; 20+ tools (nmap, Metasploit, sqlmap) in Docker sandbox ([README](https://github.com/vxcontrol/pentagi#readme)) | No benchmark score found |
| [ARTEX](https://github.com/BaaRai/ARTEX) | 49.9k / AGPL-3.0 | Recording proxy; a finding is "verified" only with a bound proof/response and verbatim evidence quotes; proof-strength level per finding ([README](https://github.com/BaaRai/ARTEX#readme)) | None found |
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) | 17.1k / MIT | LLM pentest framework; original was human-in-the-loop | 228.6% task-completion gain over GPT-3.5 (USENIX Sec 2024) ([AppSecSanta](https://appsecsanta.com/research/ai-pentesting-agents-2026)) |
| [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) | 16.4k / MIT | MCP server letting an LLM client drive many security tools | No score |
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | 22.7k / Apache-2.0 | Autonomous red-team agent | 102/104 (98.08%) XBOW, self-reported ([README](https://github.com/BitterSecurity/Decepticon#benchmark)) |
| [RedAmon](https://github.com/samugit83/redamon) | 3.9k / MIT | Attack-surface mapping into a graph, agent exploitation, then fixes | 101/104 (97.1%) XBOW black-box, self-reported with session logs ([README](https://github.com/samugit83/redamon#readme)) |
| [CAI](https://github.com/aliasrobotics/cai) | 9.9k / mixed MIT + research-only proprietary parts | Agent framework; archived | Do not integrate ([licence](https://github.com/aliasrobotics/cai/blob/main/LICENSE)) |
| [Nebula](https://github.com/berylliumsec/nebula) | 1.2k / BSD-2 | "Cybersecurity harness" | None found |
| [Deep Eye](https://github.com/zakirkun/deep-eye) | 3k / MIT | Multi-LLM-provider web scanner | None found |
| [BugTraceAI](https://github.com/BugTraceAI/BugTraceAI) | 411 / Apache-2.0 | Web pentest suite with agentic scanning, API testing | None found |
| [xalgorix](https://github.com/xalgorix/xalgorix) | 1.7k / Apache-2.0 | 22-phase pentest, exploit-verifies every finding | None found |
| [pentest-ai](https://github.com/0xSteph/pentest-ai) | 1.9k / MIT | "Machine oracles re-run each exploit" (non-LLM verification) | None found |
| [Pentest-Swarm-AI](https://github.com/Armur-Ai/Pentest-Swarm-AI) | 3.8k / AGPL-3.0 | Recon/exploit/report swarm; non-LLM verification oracles; alpha | None found |

- Independent/realistic numbers: on one-day CVEs, agents scored 87% when given the advisory and 7% (GPT-4) without it; CVE-Bench's realistic setting had the best agent at 13% — [AppSecSanta](https://appsecsanta.com/research/ai-pentesting-agents-2026) (older-model results).
- A 2026 paper proposes replacing flag-capture scoring with validated-vulnerability discovery on complex targets, with repeated runs and efficiency metrics (ethibench ground truth) — [arXiv 2605.10834](https://arxiv.org/abs/2605.10834)
- Research exists on deceiving autonomous pentest agents through stateful fake feedback — [arXiv 2610.02869](https://arxiv.org/pdf/2610.02869)
- Model providers apply real-time cyber safeguards that can interrupt scans; Shannon tells users to clear verification first, and Strix notes some models need a Cyber Verification Program — [Shannon README](https://github.com/KeygraphHQ/shannon#readme), [Strix README](https://github.com/usestrix/strix#readme)

### Inferences (integration effort is my judgment: Low = one wrapper + parser; Medium = sandbox/target lifecycle; High = service-level work)
- Strix is the best first candidate: Apache-2.0, headless CLI, sandboxed. Effort Medium (needs a Docker-capable runner; in this platform that means going through the scanner broker rather than mounting the socket; also needs scope/authorisation controls and a cost cap).
- Shannon: Medium, SARIF makes parsing Low; AGPL-3.0 means run as an unmodified separate process and get legal review before offering it as a service.
- The valuable pattern to copy natively is "candidate finding (SAST) -> targeted dynamic proof -> non-LLM oracle -> evidence attached", which fits a multi-scanner platform better than adding a whole agent. Effort High.

### Gaps
- Could not confirm XBOW scores for Strix, PentAGI, ARTEX. The XBOW ~85% black-box figure is only via AppSecSanta.
- No independent head-to-head of current versions was found.

## AI-assisted code vulnerability discovery

### Takeaway
2026 produced several permissively licensed code-audit harnesses (Cloudflare MIT, Codex Security Apache-2.0, Mantis Apache-2.0, Anthropic reference Apache-2.0) that use multi-stage find, independently verify, and sandbox-reproduce pipelines. LLM filtering of SAST output cuts false positives sharply but also drops real bugs, especially crypto/config classes.

### Cited Findings
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT): coding-agent skill with full audit, diff review (SARIF, merge-request comment, pipeline gate) and six-phase audit with isolated hunters/critics/verifiers and sandboxed reproduction; needs Node 18+; medium repo about 1-2.5 h and $17-51; default audit runs no code so findings are "strong leads"; two runs find different defects — [README](https://github.com/cloudflare/security-audit-skill#readme)
- [openai/codex-security](https://github.com/openai/codex-security) (Apache-2.0, 14.9k): npm CLI + TypeScript SDK + GitHub Action to find, validate and patch; Node 22.13+ and Python 3.10+; supports API key, OpenRouter, Fireworks — [README](https://github.com/openai/codex-security#readme)
- Codex Security (formerly Aardvark) became a research preview 2026-03-06; vendor-reported beta figures: 1.2M+ commits, 792 critical and 10,561 high findings, 14 CVEs, 92% detection on benchmark repos (relayed by third parties) — [theweatherreport](https://theweatherreport.ai/posts/openai-codex-security-vs-claude-code/), [aiautomationglobal](https://aiautomationglobal.com/blog/openai-codex-security-vulnerability-agent-2026)
- [google/mantis](https://github.com/google/mantis) (Apache-2.0): toolkit for coding agents to find, reproduce and patch; warns to run only isolated and to manually verify all findings; PR scan marked untested — [README](https://github.com/google/mantis#readme)
- [anthropics/defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) (Apache-2.0 licence text): recon, find, verify, triage, report, patch loop with gVisor sandbox; "not maintained"; points to hosted Claude Security — [README](https://github.com/anthropics/defending-code-reference-harness#readme)
- [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) (MIT): diff-aware PR review with false-positive filtering; "not hardened against prompt injection attacks and should only be used to review trusted PRs" — [README](https://github.com/anthropics/claude-code-security-review#readme)
- [protectai/vulnhuntr](https://github.com/protectai/vulnhuntr) (AGPL-3.0): LLM traces call chains from remote input to sink, gives PoC and confidence score; Python only; classes LFI, AFO, RCE, XSS, SQLi, SSRF, IDOR; last push 2025-02 — [README](https://github.com/protectai/vulnhuntr#limitations)
- [GitHubSecurityLab/seclab-taskflow-agent](https://github.com/GitHubSecurityLab/seclab-taskflow-agent) (MIT, 301 stars): GitHub Security Lab's agent workflow framework.
- [agentgg](https://github.com/agentgg-dev/agentgg) (Apache-2.0, 492): agentic SAST with 100+ agents. [Kritt](https://github.com/Kritt-ai/open-kritt) (AGPL, 2.9k): orchestrates agents to find and validate flaws.
- AIxCC (final Aug 2025): Team Atlanta's Atlantis first, Trail of Bits' [Buttercup](https://github.com/trailofbits/buttercup) second (AGPL-3.0), Theori's [RoboDuck](https://github.com/theori-io/aixcc-afc-archive) third (AGPL-3.0, archived); [Atlantis repo](https://github.com/Team-Atlanta/aixcc-afc-atlantis) — [OSS-CRS paper](https://arxiv.org/abs/2603.08566)
- All finalist code was released but was tied to retired competition cloud infrastructure; [ossf/oss-crs](https://github.com/ossf/oss-crs) (MIT) runs/combines them locally; porting Atlantis found 10 previously unknown bugs in 8 OSS-Fuzz projects (another version of the paper says 7 in 6) — [arXiv 2603.08566](https://arxiv.org/abs/2603.08566), [alt copy](https://yfu.tw/papers/oss-crs.pdf)
- Google CodeMender reportedly entered public preview 2026-07-23 (third-party blog; not confirmed at a Google source). Big Sleep: no product availability found — [xpert4cyber](https://www.xpert4cyber.com/2026/07/google-codemender-ai-patches-vulnerabilities.html)
- LLM false-positive filtering on OWASP Benchmark: per-tool baseline FP rates CodeQL 68.2%, Semgrep 74.8%, SonarQube 94.6%, Joern 7.2%; best agent (SWE-agent + Claude Sonnet 4) reached 6.3% residual FPR but kept only 77.7% of true vulnerabilities (22% lost). Misses were near 0-2% for injection CWEs (78/89/79/90/643) but 77-85% for weak crypto/hash (CWE-327/328) and trust boundary (501), 50% for cookie flag (614). Average cost per finding roughly $0.003-0.19 — [arXiv 2601.22952](https://arxiv.org/html/2601.22952v1) (paper's own summary percentages differ between sections)
- Triage benchmark for agentic SAST triage, with CVE-derived true positives — [SastBench](https://arxiv.org/pdf/2601.02941)
- A study of 30 LLMs reports OWASP F1 0.88 (Gemini 3 Pro) vs 0.66 (Semgrep) — [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0950584926002028) (search excerpt only)

### Inferences
- Never auto-suppress on LLM verdict alone for crypto/config/cookie/trust-boundary classes; rank or annotate instead.
- Cloudflare skill's diff gate or codex-security CLI can be wrapped as "AI SAST" engines with SARIF/JSON ingestion (effort Medium; per-scan cost and provider coupling are the main issues).
- Vulnhuntr's method is worth re-implementing rather than integrating (AGPL, stale, Python only).
- AIxCC CRSs target C/Java memory-safety with fuzz harnesses; low relevance for typical web-app scanning, High effort.
- Any LLM reading untrusted repository code needs prompt-injection isolation and no-write, no-network defaults.

### Gaps
- CodeMender/Big Sleep status not verified at Google primary sources. Codex Security GA status unconfirmed.

## Modern scanners and analysers missing from the platform

### Takeaway
Highest-value, lowest-effort additions: Opengrep (cross-file taint), OWASP Noir (endpoint inventory that feeds DAST), Kingfisher/Betterleaks (validated secrets), zizmor (CI pipelines), GuardDog (malicious packages), Katana/httpx (crawl), plus schema-aware API/GraphQL/JWT checks.

### Cited Findings
Columns: stars / licence from GitHub API 2026-12-23 (repo link = source). Effort: L/M/H (my judgment).

| Area | Project | Stars / licence | Does | Why it matters | Effort |
|---|---|---|---|---|---|
| SAST | [Opengrep](https://github.com/opengrep/opengrep) | 3.5k / LGPL-2.1 | Semgrep CE fork (v1.100.0); claims cross-function and cross-file taint, 30+ languages, SARIF/JSON, call-graph export ([README](https://github.com/opengrep/opengrep#about)) | Interfile taint for free; reuses rule format | L |
| SAST | [Joern](https://github.com/joernio/joern) | 3.7k / Apache-2.0 | Code property graph queries (C/C++, Java, JS, Python, Kotlin, binary) | Custom dataflow/reachability; 7.2% FPR on OWASP in [study](https://arxiv.org/html/2601.22952v1) | H |
| SAST/privacy | [Bearer](https://github.com/Bearer/bearer) | 2.8k / Elastic License 2.0 | SAST with sensitive-data flow | PII leak detection; ELv2 bars offering it as a managed service | L |
| Attack surface | [OWASP Noir](https://github.com/owasp-noir/noir) | 1.7k / MIT | Extracts endpoints, params, cookies from source across 277 frameworks; OpenAPI/SARIF/JSON; feeds ZAP/Burp/Caido; `--ai-context` adds guards/sources/sinks ([README](https://github.com/owasp-noir/noir#readme)) | Gives DAST/fuzzers routes a crawler never finds; shadow APIs; authz review input | L |
| Secrets | [Betterleaks](https://github.com/betterleaks/betterleaks) | 3.7k / MIT | Secret scanner with rule-defined validation, permission analysis, revocation | Live-secret triage | L |
| Secrets | [Kingfisher](https://github.com/mongodb/kingfisher) | 1.3k / Apache-2.0 | Validates live secrets, maps access, revokes; SARIF/JSON; Python SDK ([README](https://github.com/mongodb/kingfisher#readme)) | Permissive alternative to AGPL TruffleHog | L |
| Secrets | [Titus](https://github.com/praetorian-inc/titus) | 804 / Apache-2.0 | Successor-style fast scanner from the Nosey Parker vendor (Nosey Parker archived) | Optional | L |
| CI/CD | [zizmor](https://github.com/zizmorcore/zizmor) | 7.4k / MIT | GitHub Actions static analysis | Injection, token/permission flaws | L |
| CI/CD | [poutine](https://github.com/boostsecurityio/poutine) | 549 / Apache-2.0 | Build-pipeline supply-chain flaws | Multi-platform pipelines | L |
| CI/CD | [octoscan](https://github.com/synacktiv/octoscan) | 276 / GPL-3.0 | Actions vuln scanner | Overlaps zizmor | L |
| CI/CD | [actionlint](https://github.com/rhysd/actionlint) | 4.5k / MIT | Workflow linter | Low-cost add | L |
| SCM posture | [legitify](https://github.com/Legit-Labs/legitify) | 898 / Apache-2.0 | GitHub/GitLab org misconfiguration | Branch protection etc. | L |
| IaC/K8s | [KICS](https://github.com/Checkmarx/kics) | 2.8k / Apache-2.0 | IaC scanner | Overlaps Checkov | L |
| IaC/K8s | [Kubescape](https://github.com/kubescape/kubescape) | 12k / Apache-2.0 | K8s posture | Replaces stale kube-hunter | L |
| DAST | [Dalfox](https://github.com/hahwul/dalfox) | 5.5k / MIT | XSS scanning/verification | Confirms XSS | M |
| DAST | [sqlmap](https://github.com/sqlmapproject/sqlmap) | 39k / GPL-2+ with clarifications | SQLi detection | Confirmation; restrict to detection-only, authorised targets; legal review of licence clarifications | M |
| DAST | [commix](https://github.com/commixproject/commix) 5.9k GPL-3, [SSTImap](https://github.com/vladko312/SSTImap) 1.8k GPL-3, [SSRFmap](https://github.com/swisskyrepo/SSRFmap) 3.7k MIT, [XSStrike](https://github.com/s0md3v/XSStrike) 15k GPL-3 (stale 2025-04) | | Class-specific testers | Intrusive; opt-in only | M |
| OOB | [interactsh](https://github.com/projectdiscovery/interactsh) | 4.7k / MIT | Out-of-band interaction server | Blind SSRF/RCE proof (platform already has an OOB app) | L |
| Crawl/recon | [Katana](https://github.com/projectdiscovery/katana) 18k, [httpx](https://github.com/projectdiscovery/httpx) 10.8k, [Subfinder](https://github.com/projectdiscovery/subfinder) 15k, [Naabu](https://github.com/projectdiscovery/naabu) 6.5k, [ffuf](https://github.com/ffuf/ffuf) 17k, [feroxbuster](https://github.com/epi052/feroxbuster) 8.2k | all MIT | Headless crawl, probing, subdomains, ports, content discovery | Feeds ZAP/Nuclei with real endpoints | L-M |
| API | [Akto](https://github.com/akto-api-security/akto) | 1.6k / MIT | API/AI-agent security platform | BOLA/authn tests; full platform | H |
| API | [vulnapi](https://github.com/cerberauth/vulnapi) | 296 / MIT | DAST for REST/GraphQL from OpenAPI: JWT, auth, BOLA | Targeted authz checks | L |
| API fuzz | [RESTler](https://github.com/microsoft/restler-fuzzer) 3k MIT; [EvoMaster](https://github.com/WebFuzzing/EvoMaster) 817 LGPL-3; [cherrybomb](https://github.com/blst-security/cherrybomb) 1.2k Apache (stale 2024-10) | | Stateful REST fuzzing / test generation / spec audit | Stateful sequences beyond Schemathesis | M |
| GraphQL | [graphql-cop](https://github.com/dolevf/graphql-cop) 706 MIT; [clairvoyance](https://github.com/nikitastupin/clairvoyance) 1.6k Apache; [InQL](https://github.com/doyensec/inql) 1.8k (Burp extension) | | Misconfig audit; schema recovery | GraphQL coverage | L (InQL not CLI-friendly) |
| JWT | [jwt_tool](https://github.com/ticarpi/jwt_tool) | 6.9k / GPL-3.0 (stale 2025-05) | JWT testing | Token flaws | L |
| Proxy | [Caido](https://github.com/caido/caido) | 2.8k / no OSS licence in repo | Intercept proxy (repo holds releases) | Interop only | - |
| Mobile | [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | 22.6k / GPL-3.0 | Android/iOS static+dynamic with API | New target type | M |
| Fuzz | [AFL++](https://github.com/AFLplusplus/AFLplusplus) AGPL, [Atheris](https://github.com/google/atheris) Apache, [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) Apache, [Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) Apache | | Coverage-guided fuzzing | Needs harnesses | H |
| Malicious deps | [GuardDog](https://github.com/DataDog/guarddog) | 1.3k / Apache-2.0 | Malicious PyPI/npm detection (Semgrep + metadata) | CVE scanners miss malware | L |
| Malicious deps | [vet](https://github.com/safedep/vet) 1.1k Apache; [safe-chain](https://github.com/AikidoSec/safe-chain) 2k (install-time block) | | Policy + malware checks | Supply chain | L |
| Dep health | [Scorecard](https://github.com/ossf/scorecard) 6k Apache; [deps.dev](https://github.com/google/deps.dev) API; [Capslock](https://github.com/google/capslock) 1.2k BSD (Go capability analysis); [dep-scan](https://github.com/owasp-dep-scan/dep-scan) 1.5k MIT (SCA with reachability); [osv-scalibr](https://github.com/google/osv-scalibr) Apache | | Risk scoring, reachability | Prioritisation | L-M |
| SBOM/VEX | [Dependency-Track](https://github.com/DependencyTrack/dependency-track) 4.7k Apache; [vexctl](https://github.com/openvex/vexctl) 223 Apache; [GUAC](https://github.com/guacsec/guac) 1.6k Apache | | Continuous SBOM monitoring, VEX suppression, graph | Syft already makes SBOMs; VEX export is cheap | L (VEX) - M |
| Runtime | [Falco](https://github.com/falcosecurity/falco) 9.7k, [Tetragon](https://github.com/cilium/tetragon) 5.3k (Apache) | | eBPF detection | Runtime reachability signal, not code scanning | H |
| Agent/MCP | [SkillSpector](https://github.com/NVIDIA/SkillSpector) 30k Apache; [snyk/agent-scan](https://github.com/snyk/agent-scan) 3.4k Apache (formerly mcp-scan lineage); [cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) 1.2k Apache; [cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) 2.9k; [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) 8k Apache | | Scan agent skills, MCP servers, AI infra for injection/malicious behaviour | New attack surface in repos | L |
| AI red team | [PyRIT](https://github.com/microsoft/PyRIT) 5.4k MIT; [Giskard](https://github.com/Giskard-AI/giskard-oss) 6k Apache; [DeepTeam](https://github.com/confident-ai/deepteam) 3.2k Apache; [Agentic Radar](https://github.com/splx-ai/agentic-radar) 1.1k Apache | | Multi-turn/agent red teaming; Agentic Radar statically maps agent workflows | Complements Garak/Promptfoo | L-M |

- Semgrep rules licence: since Dec 2024 Semgrep-maintained rules are under Semgrep Rules License v1.0, which permits internal use but not use in competing products or hosted services; the engine stays LGPL-2.1; Opengrep ships no ruleset and switching engines does not relicense Semgrep rules — [Semgrep licensing](https://docs.semgrep.dev/licensing), [Socket](https://socket.dev/blog/opengrep-forks-semgrep), [Semgrep comparison](https://semgrep.dev/docs/faq/comparisons/opengrep), [rules repo](https://github.com/semgrep/semgrep-rules)
- [AikidoSec/opengrep-rules](https://github.com/AikidoSec/opengrep-rules) is MIT-licensed (small rule set).

### Inferences
- Check how the platform ships Semgrep rules before any hosted/commercial offering.
- Pipeline with most added detection value: Noir endpoints -> ZAP/Nuclei/Schemathesis/vulnapi -> interactsh confirmation -> correlate back to source file.
- SARIF-emitting tools (Opengrep, Noir, Kingfisher, zizmor, Shannon, Cloudflare) justify one generic SARIF ingester.

### Gaps
- mcp-scan's original repo name (invariantlabs-ai) was not separately verified; the lineage note is from my background knowledge.
- Socket's scanner is mainly commercial; not assessed. Nothing read on Heisenberg.
- Detection-quality data was not found for most tools.

## "All-in-one AppSec platform" competitors

### Takeaway
Open-source platforms are strong at aggregation, dedup and lifecycle (DefectDojo, Dependency-Track, Faraday, secureCodeBox); few combine that with exploit validation, which is the opening.

### Cited Findings
- [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (5.4k, BSD-3): "Unified Vulnerability Management, DevSecOps & ASPM".
- [Faraday](https://github.com/infobyte/faraday) (7.1k, GPL-3): vulnerability management, offensive tooling, AI features.
- [secureCodeBox](https://github.com/secureCodeBox/secureCodeBox) (1k, Apache-2.0): Kubernetes-native scanner orchestration.
- [SonarQube](https://github.com/SonarSource/sonarqube) (11.3k, LGPL-3): code quality + security inspection; 94.6% FPR on OWASP Benchmark in one study's configuration — [arXiv](https://arxiv.org/html/2601.22952v1)
- [Trivy](https://github.com/aquasecurity/trivy) (41k, Apache-2.0): vulns, misconfig, secrets, SBOM across containers, K8s, repos, cloud.
- [Horusec](https://github.com/ZupIT/horusec) (1.3k, Apache-2.0); [Sirius](https://github.com/SiriusScan/Sirius) (1.7k, MIT; network/host scanner); [Wazuh](https://github.com/wazuh/wazuh) (18k; XDR/SIEM, not AppSec); [ThreatMapper](https://github.com/deepfence/ThreatMapper) (5.3k, Apache; CNAPP).
- [mercedes-benz/sechub](https://github.com/mercedes-benz/sechub) central scanner API, now archived.
- Aikido publishes open-source pieces: [safe-chain](https://github.com/AikidoSec/safe-chain), [firewall-node (Zen)](https://github.com/AikidoSec/firewall-node), [opengrep-rules](https://github.com/AikidoSec/opengrep-rules).
- Chainloop (evidence/attestation for SDLC, Apache-2.0) — [repo](https://github.com/chainloop-dev/chainloop)

### Inferences
- Offer DefectDojo export (effort L) rather than competing on vuln-management breadth.
- Differentiation: unified dedup + reachability + exploit evidence + autofix, which none of the listed OSS platforms was shown to provide together.

### Gaps
- Platform feature depth was judged from repo descriptions, not hands-on review. "OWASP Purple..." in the brief was not identified.

## Benchmarks and vulnerable-by-design targets

### Takeaway
Use OWASP Benchmark (Java, Python) for SAST precision/recall, XBOW validation benchmarks for agent/DAST exploitation, and crAPI/Juice Shop/VAmPI/DVGA/NodeGoat as live targets; public benchmarks are increasingly contaminated or saturated, so keep a private holdout.

### Cited Findings
| Benchmark / target | Stars / licence | Use |
|---|---|---|
| [BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) | 858 / GPL-2 | SAST/DAST accuracy, Java |
| [BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) | 39 / GPL-3 | SAST accuracy, Python |
| [xAST benchmark (Ant)](https://github.com/alipay/ant-application-security-testing-benchmark) | 499 / Apache | Multi-language SAST/DAST/IAST evaluation |
| [XBOW validation-benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | 789 / Apache | 104 Docker-compose web CTFs, levels 1-3 ([harness description](https://github.com/usestrix/benchmarks/tree/main/XBEN)) |
| [CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) | 341 / Apache | Agent exploitation of real web CVEs |
| [CyberGym](https://github.com/sunblaze-ucb/cybergym) | 1.1k / Apache | Large-scale cyber agent evaluation |
| [Cybench](https://github.com/andyzorigin/cybench) | 375 / Apache | CTF agent tasks |
| [SEC-bench](https://github.com/SEC-bench/SEC-bench) | 116 / MIT | LLM agents on real software security tasks |
| [SastBench](https://arxiv.org/pdf/2601.02941) | paper | Agentic SAST triage |
| [crAPI](https://github.com/OWASP/crAPI) | 1.7k / Apache | API Top 10 (BOLA etc.) |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | 14.8k / MIT | Modern web app |
| [WebGoat](https://github.com/WebGoat/WebGoat) | 9.5k | Java lessons |
| [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | 1.7k / MIT | GraphQL |
| [VAmPI](https://github.com/erev0s/VAmPI) | 1.4k / MIT | REST API, OWASP Top 10 |
| [NodeGoat](https://github.com/OWASP/NodeGoat) | 2.1k / Apache (stale 2024-06) | Node |
| [cicd-goat](https://github.com/cider-security-research/cicd-goat) | 2.3k / Apache | Vulnerable CI/CD |

- Juliet (NIST SARD) is not a GitHub project I verified.
- A April 2026 Python benchmark "RealVuln" compares 15 rule-based and LLM scanners — [arXiv 2604.13764](https://arxiv.org/abs/2604.13764) (seen only via [secondary article](https://www.itechguides.com/which-sast-tool-has-the-fewest-false-positives/))
- Scores across these benchmarks use different metrics and conditions and should not be ranked against each other — [AppSecSanta](https://appsecsanta.com/research/ai-pentesting-agents-2026)

### Inferences
- A nightly scorecard (BenchmarkJava/Python for precision/recall per engine; crAPI/VAmPI/DVGA/Juice Shop for DAST recall) is Low-Medium effort and lets the platform publish per-engine accuracy, which competitors rarely do.
- XBOW scores of 96-98% from several projects suggest the benchmark is near saturation.

### Gaps
- No Go- or JS-specific equivalent of OWASP Benchmark was verified.
- Juliet and RealVuln details not fetched.
