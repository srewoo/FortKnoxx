# AI-era AppSec detection and validation: state of the art (as of December 2026)

Reading key: [IND] = independent or academic result; [VENDOR] = self-reported by a party selling the thing; [2nd] = figure seen through a secondary source or search excerpt, verify before quoting. Most arXiv items are preprints (not peer reviewed). Numbers from different datasets are not comparable with each other. Several paper figures were read through an automated page summariser, so check exact wording before quoting.

## 1. Which flaw classes cause breaches and bounty payouts, and which do pattern tools miss?

### Takeaway
Broken access control is the top application risk and is where pattern SAST/DAST is close to blind (0/30 for CodeQL and Semgrep in one BAC benchmark). For initial breach access, exploitation of known vulnerabilities (mostly in third-party or edge software) has overtaken stolen credentials, so dependency and patch prioritisation matter as much as first-party code analysis.

### Cited Findings
- OWASP Top 10:2025 order: A01 Broken Access Control (SSRF now folded in), A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software/Data Integrity, A09 Logging and Alerting, A10 Mishandling of Exceptional Conditions (new). A01 found in 3.73% of apps tested; A02 3.00%; A04 3.80%; A03 has few occurrences but highest average exploit and impact scores; data from 2.8M+ applications — [OWASP](https://top10.owasp.org/2025/0x00_2025-Introduction)
- OWASP API Security Top 10 (2023): API1 BOLA, API2 Broken Authentication, API3 Broken Object Property Level Authorization, API4 Unrestricted Resource Consumption, API5 BFLA, API6 Unrestricted Access to Sensitive Business Flows, API7 SSRF — [Practical DevSecOps](https://www.practical-devsecops.com/owasp-api-security-top-10/) [2nd]
- Verizon DBIR 2026 (released May 2026): vulnerability exploitation is the top initial access vector at 31% (20% in the 2025 edition), phishing 16%, credential abuse 13% (credentials still appear somewhere in 39% of breaches); only 26% of CISA KEV flaws fully remediated (was 38%); median time to full remediation 43 days (was 32) — [SC World](https://www.scworld.com/news/verizon-dbir-2026-vulnerability-exploits-top-initial-access-as-patching-coverage-falls), [Kiteworks](https://www.kiteworks.com/cybersecurity-risk-management/vulnerability-exploitation-overtaking-credentials/) [2nd]. One page gives different prior-year values ([datawater](https://datawater.com/verizon-dbir-2026-vulnerability/)).
- HackerOne 9th HPSR (July 2024 to June 2025): IDOR valid reports +29%, rewards +23%; Improper Access Control up 18-19%; XSS and SQLi declining; valid AI-system vulnerability reports +210%, prompt injection +540%; autonomous agents made 560+ valid submissions — [HackerOne](https://www.hackerone.com/blog/ai-security-trends-2025), [report PDF mirror](https://raw.githubusercontent.com/jacobdjwilson/awesome-annual-security-reports/main/Annual%20Security%20Reports/2025/HackerOne-Hacker-Powered-Security-Report-2025.pdf) [VENDOR platform data]
- CISA review of FY2024-2025 (published Aug 2026): CWE-20 ranks first in KEV; "stubborn" weakness classes are 41.5% of KEV entries; CWE-22 path traversal and CWE-78 command injection remain prominent — [CISA](https://www.cisa.gov/sites/default/files/2026-11/cisa-vulnerability-review-fy-2024-2025-508c.pdf), [RTD Journal](https://rtdjournal.com/cisa-exploited-vulnerabilities-still-unforgivable-weaknesses/) [2nd for the percentage]
- BOLA taxonomy from HackerOne disclosures 2021-2026 [IND]: of 200 sampled IDOR/access-control reports, 107 classified, 84 (78.5%) true BOLA; state-changing actions on other users' objects are 41.7% of confirmed cases (i.e. write/action BOLA, not just reads); 11.9% vertical privilege failures; GraphQL global IDs exploited across platforms — [arXiv 2605.25865](https://arxiv.org/abs/2605.25865)
- BAC-Bench (30 disclosed advisories, 25 repos, 3 languages, 9 frameworks) [IND preprint]: CodeQL 0/30, Semgrep 0/30, plain LLM agent 3/30, route-by-route agent (Absentia) 19/30 — [arXiv 2610.00977](https://arxiv.org/html/2610.00977v1)
- Real-CVE Java study (502 flaws, EASE 2024): single SAST tools detected 11.2% to 26.5% (FindSecBugs best); custom rules lifted Semgrep to 44.7%; 87.3% of real flaws undetected across selected tools — [SMU study](https://ink.library.smu.edu.sg/cgi/viewcontent.cgi?article=9979&context=sis_research)

### Inferences
- Systematic misses for pattern tools: missing-check flaws (BOLA/BFLA/property-level authz, there is no bad token to match), business-logic and state-machine abuse, multi-step auth flows, fail-open error handling, cross-route composition, and second-order flows. A dataflow verifier that only proves source-to-sink taint cannot find an absent guard.
- The highest-value addition for this platform is an authorization-centric engine (route inventory, guard inventory, per-route invariants, ownership checks), then runtime differential authz testing to prove it.
- Prioritising dependency findings by KEV/EPSS/reachability is justified by the DBIR shift.

### Gaps
- Did not retrieve the Verizon report itself, a Bugcrowd 2025/26 report, DBIR third-party/supply-chain or secrets percentages, or the full CISA top-10 CWE table.

## 2. How do the best LLM-based finders work and how well?

### Takeaway
The winning pattern is not "ask an LLM to review a file": it is decompose (per route/function/candidate), give agentic read access to the repo plus program-analysis facts, generate hypotheses, then adversarially refute and, ideally, execute. Even so, on real vulnerabilities the best measured discovery rates are roughly 25-70% and run-to-run variance is material.

### Cited Findings
Benchmarks and independent measurements
- RealVuln (796 Python flaws, 26 repos, paper dated 31 Mar 2026) precision / recall / F3 / $ per 100k LOC: Semgrep 0.205/0.175/17.7/free; Snyk Code 0.282/0.167/17.4; SonarQube 0.611/0.065/7.1; Claude Sonnet 4.6 0.785/0.498/51.7/$83; Gemini 3.1 Pro 0.774/0.491/51.0/$136; Claude Opus 4.6 0.790/0.456/47.7/$123; Kimi K2.5 0.683/0.450/46.6/$11; GLM-5 0.753/0.439/45.8/$34; Grok 4.20 0.927/0.263. Top entry Kolega.Dev 0.388/0.809/73.0 is the authors' own product (conflict of interest) — [arXiv 2604.13764](https://arxiv.org/html/2604.13764v1)
- Operational ground truth from one organisation (bug bounty, pentest, internal reports): discovery rate GPT-5.5 on pull requests 57% (95% CI 42-72); Sonnet 4.6 repository strategy 69% (CI 56-81); one codebase only — [arXiv 2611.31606](https://arxiv.org/abs/2611.31606) [IND]
- AnonVul business-logic benchmark (132 flaws, 9 languages, PoC-verified): best of six agents 23.11% success; restoring software identity on a 20-case cohort raised discovery 21.25% to 40.83% (memorisation inflates results) — [arXiv 2610.17542](https://arxiv.org/abs/2610.17542) [IND]

Access-control specific
- Semgrep study (Sept 2025, 11 Python apps): Claude Code 86% false positives (46 findings), Codex 82% (21 findings); IDOR true-positive rate Claude Code 22% (13 of 59), Codex o4-mini 0/5, later GPT-5-Codex 4.5% (2 of 44); three identical scans of one app returned 3, 6 and 11 findings — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex/), [IDOR follow-up](https://semgrep.dev/blog/2025/can-llms-detect-idors-understanding-the-boundaries-of-ai-reasoning/) [VENDOR testing competitors, 2025 models]
- Semgrep hybrid (Nov 2025 private beta): enumerate routes with static analysis, LLM examines auth checks per handler, flag candidates, taint trace without ownership check. Claimed 61% IDOR precision on one customer vs 22% for Claude Code alone and "90% better recall" (no absolute recall). Post also states 88% FP for Claude Code, inconsistent with 22% precision — [Semgrep](https://semgrep.dev/blog/2025/ai-powered-detection-with-semgrep/) [VENDOR]
- Absentia: (1) agents profile framework/auth and write extraction patterns that build a route-guard-input-sensitive-operation graph with file:line; (2) one agent per route states invariants and tries to construct a violating request; (3) cross-route composition; (4) incremental re-use by file hash. Ablation: plain agent 3/30, 6 reports, 73.6% precision; + per-route decomposition 18/30, 119 reports, 40.5%; + falsification 19/30, 77 reports, 50.8% (LLM verifier; a human reviewer put it at 42% vs 43% without falsification, so the falsification precision gain did not replicate). Median $44 per run (range $2-$316, MiniMax-2.5), about $0.20 per route; median commit reuses 37% of routes. On OWASP Benchmark Python Youden J 0.43 vs IRIS 0.24; Java CodeQL 0.49 vs 0.37 — [arXiv 2610.00977](https://arxiv.org/html/2610.00977v1) [IND preprint]
- FLINT (Nov 2026): LLM enumerates endpoints and may flag any data access as needing a guard, but only a symbolic verifier (provenance plus interprocedural dataflow over a lattice) may clear it; 112 exploitable zero-day BAC flaws reported in projects such as Gitea, Grafana, Strapi (30 in >20k-star projects) — [arXiv 2611.27270](https://arxiv.org/abs/2611.27270) [IND preprint; vendor-side confirmations pending beyond Mattermost]

LLM + static analysis
- IRIS (LLM infers taint sources/sinks for CodeQL, then filters paths) on CWE-Bench-Java, 120 CVEs: CodeQL 27 detected, avg false discovery rate 90.03%, F1 0.076; IRIS+GPT-4 55 detected, FDR 84.82%, F1 0.177 (GPT runs from Apr-May 2024) — [arXiv 2405.17238v3](https://arxiv.org/html/2405.17238v3)
- Recall-first ruleset (2,070 rules, 15 languages) on 252 held-out vulnerabilities: 75 found vs 42 for community baseline; both still miss most — [arXiv 2612.33607](https://arxiv.org/abs/2612.33607) [IND preprint]

Frontier labs and products
- AIxCC final (Aug 2025): across finalists 54/63 synthetic vulns found (86%), 43 patched (68%), 18 real zero-days (11 patches), about $152 compute per task, about 45 min per patch. Older write-ups use a denominator of 70 — [aicyberchallenge.com](https://aicyberchallenge.com/), [agentic-cyber-explorer](https://agentic-cyber-explorer.pages.dev/events/darpa-aixcc-final-results-2025/) [2nd]. Team Atlanta: 43 found, 31 patched (72.1% of found) — [ATLANTIS paper](https://taesoo.kim/pubs/2025/kim:atlantis.pdf)
- Anthropic (Feb 2026): Opus 4.6 found 500+ high-severity OSS flaws using a VM with debuggers and fuzzers, no bespoke scaffold; humans validated; pre-validation FP count not disclosed — [Anthropic](https://www.anthropic.com/research/zero-days), [aihola](https://aihola.com/article/opus-46-zero-day-vulnerabilities) [VENDOR]. Claude Security public beta April 2026 — [cloudspress](https://www.cloudspress.com/anthropics-claude-code-security-reviews-target-the-risks-of-faster-ai-generated-code/) [2nd]
- OpenAI Codex Security (ex-Aardvark, March 2026): claims false positive rate cut by more than half, noise down up to 84% — [OpenAI](https://openai.com/index/codex-security-now-in-research-preview/), [resultsense](https://www.resultsense.com/news/2026-03-11-openai-codex-security-research-preview) [VENDOR, relative only]
- Google Big Sleep (Aug 2025): 20 OSS vulnerabilities found and reproduced by the agent, human check before reporting — [TechCrunch](https://techcrunch.com/2025/08/04/google-says-its-ai-based-bug-hunter-found-20-security-vulnerabilities/)
- ZeroPath self-benchmark: 80% detection, 25% FP overall; 87.5% on business logic/authn, but that set is 8 toy-app challenges — [ZeroPath](https://zeropath.com/blog/benchmarking-zeropath), [DEV critique](https://dev.to/david_wong_385a84d9ceb3bb/the-false-positive-problem-in-ai-security-scanners-54dc) [VENDOR]. Corgea: 82.35% precision / 89.36% recall on a deliberately vulnerable repo, self-labelled — [DEV](https://dev.to/david_wong_385a84d9ceb3bb/the-false-positive-problem-in-ai-security-scanners-54dc) [VENDOR]

Refutation and empirical gates
- Refute-or-Promote (Apr 2026): adversarial agents try to disprove candidates at each gate, with context asymmetry and a cross-model critic; about 79% of 171 candidates killed before disclosure (83% on a prospective n=30 subset); 4 CVEs. Ten reviewers unanimously endorsed a non-existent OpenSSL padding oracle that a single empirical test disproved; authors made empirical validation mandatory — [arXiv 2604.19049](https://arxiv.org/abs/2604.19049) [IND, single author]

### Inferences
- Architecture to copy: (1) deterministic inventory (routes, guards, sinks, models) from AST/call graph; (2) one bounded agent task per route or candidate, with repo read/search tools and dataflow facts; (3) a separate refuter with different context/model; (4) execution oracle where possible; (5) deterministic verifier holds the right to dismiss (FLINT asymmetry: LLM may raise, only proof may clear); (6) incremental caching by file hash for cost.
- Decomposition, not prompt wording, delivers recall (3/30 to 18/30); it costs precision that must be recovered by validation.

### Gaps
- No measured precision/recall found for DryRun, Vulnhuntr, XBOW against source code, or Copilot security agents. No late-2026 Big Sleep total. OpenAI November 2026 model posts not opened.

## 3. LLM false-positive triage: results and best practice

### Takeaway
LLM triage works well when given the source-to-sink trace and CWE-specific rubrics on well-scoped bug types (F1 about 0.9, or 90%+ of FPs identified), but it can silently kill true bugs, depends heavily on the model, and is biased toward believing claims that a protection exists.

### Cited Findings
- ZeroFalse (CodeQL alerts; full annotated trace + CWE micro-rubric + checklist vs rule ID and local code): OWASP F1 0.91 best; on 58 real Java alerts (OpenVuln) gpt-5 went 0.621 to 0.955 (P 1.0, R 0.91), gpt-oss-20b 0.523 to 0.904; gemini-2.5-pro fell 0.615 to 0.372 — [arXiv 2510.02534](https://arxiv.org/html/2510.02534)
- Agent-based filtering (ISSTA 2026): OWASP Benchmark FP share cut from 92%+ to 6.3% (best); up to 93.3% of CodeQL Java FPs identified; on post-cutoff OSS-Fuzz C/C++, SWE-agent + Sonnet 4 identified 95.5% of FPs at 95.5% precision vs 36.4% for plain prompting; weak models gain little; aggressive filtering suppresses true vulns; cost varies widely — [arXiv 2601.22952](https://arxiv.org/abs/2601.22952)
- Tencent industrial study (433 alerts, non-security bug types such as null deref/OOB): hybrid LLM+static removed 94-98% of FPs; $0.0011-$0.12 and 2.1-109.5 s per alarm vs 10-20 min manual; best method recall of true bugs 0.75-0.88 (i.e. 12-25% of real bugs lost) — [arXiv 2601.18844](https://arxiv.org/abs/2601.18844)
- Recall-first + cheap LLM verifier: cut 96% of false alarms and kept 92.5% of real issues on production code, yet improved F1 for none of the tested models on public vulnerabilities — [arXiv 2612.33607](https://arxiv.org/pdf/2612.33607)
- Deference bias (916 PrimeVul pairs, 16,572 audits): true static evidence barely helped (+0.02); false assurances ("the check exists") lowered real-vuln detection by up to 19 points; false alarms did not lower accuracy. Prompt instructions did not reliably fix it; verifying each claim in a separate call and showing refuted claims gained 12 points (weaker on a second model) — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876)
- Semgrep Assistant: "96% agreement" applies to human agreement with its verdicts (live data, 6.5M+ findings, as of Aug 2025), not scanner precision; researchers agreed with its false-positive calls far less (41%) in the early-2025 write-up; handles about 60% of triage — [metrics docs](https://semgrep.dev/docs/semgrep-assistant/metrics), [engineering blog](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/) [VENDOR]
- PrimeVul (ICSE 2025): a 7B model scoring 68.26% F1 on BigVul scored 3.09% on PrimeVul — [ICSE](https://www.computer.org/csdl/proceedings-article/icse/2025/056900a469/215aWRJLUZy)
- 13 models on 515 functions: identical answers across three runs for only 83.0-86.9% — [arXiv 2611.28584](https://arxiv.org/pdf/2611.28584v1) [2nd, excerpt]
- Memoir (learns verified false-positive memories) reports F1 99.43% at spotting FP alerts vs IRIS recall 0.39 and zero-shot 0.09 on its data — [arXiv 2608.09181](https://arxiv.org/html/2608.09181v1) [author-reported, treat cautiously]

### Inferences
- Best practice: feed the dataflow slice plus guard/sanitizer definitions and a per-CWE rubric; require cited file:line for every dismissal; machine-verify each cited sanitizer/guard before accepting a dismissal; keep a three-state verdict (confirmed / refuted-with-proof / unverified) and never auto-delete on LLM opinion; sample dismissals for audit and report a measured false-dismissal rate; pin model and version and regression test on a golden set.

### Gaps
- LLM4SA, LLMxCPG and Vul-RAG primary results were not retrieved. LLM4SA 81% P / 94% R (memory bugs only) is secondhand via ZeroFalse. No study found on calibrated confidence or self-consistency voting for security triage specifically.

## 4. Exploit/proof validation

### Takeaway
An externally observed effect (canary read, out-of-band callback, script execution in a browser, cross-identity data match) is the highest-confidence signal; "the PoC ran" or "several LLMs agree" is not. Failure to exploit does not prove a finding false.

### Cited Findings
- XBOW uses per-class validators (LLM or code), e.g. headless browser to confirm XSS execution, and planted canaries for read/injection proofs; strength varies by validator; business logic is hard to auto-verify and some false positives remain — [XBOW](https://xbow.com/blog/introducing-assessment-guidance), [analysis](https://blog.aidanjohn.org/2025/09/27/xbow-agentic-pentesting-with-zero.html), [Dark Reading](https://www.darkreading.com/vulnerabilities-threats/ai-based-pen-tester-top-bug-hunter-hackerone)
- Ulysses (web): multi-agent exploit harness that accepts a proof only on independently observed execution effects; proofs for 10 of 25 real advisories plus 4 new (5 languages, 7 frameworks) — [arXiv 2610.31831](https://arxiv.org/abs/2610.31831)
- PoC-Gym (Java, SAST traces): 116/338 runs (34.3%) passed runtime validation but only 65 (19.2%) reached the true vulnerable location (12 of 20 CVEs); about 44% of "validated" PoCs were not hitting the real sink — [arXiv 2602.04165v3](https://arxiv.org/html/2602.04165v3)
- ARTEMIS vs 10 human pentesters on ~8,000 hosts (Dec 2025): second overall, 82% of submissions valid (about 18% false positives), e.g. read "200 OK" bounce-to-login as successful default-credential login; missed a GUI RCE that ~80% of humans found; $18/h vs $60/h — [arXiv 2512.09882](https://arxiv.org/abs/2512.09882)
- AuthProbe: OpenAPI-driven, 2+ identities, discovers each identity's objects, attempts cross-identity reads, confirms by comparing with the owner's ground-truth fetch; detected all planted reads with no FPs on a hardened twin, synthetic API only, read-focused — [arXiv 2607.20574](https://arxiv.org/abs/2607.20574)
- Fuzzing: Google credits AI-written/improved OSS-Fuzz targets with 26 vulnerabilities (incl. OpenSSL CVE-2024-9143) and 370k+ added covered lines in 272 C/C++ projects — [OSS-Fuzz](https://google.github.io/oss-fuzz/research/llms/target_generation/) [VENDOR/2nd]. QuartetFuzz: 42 reports, 29 confirmed/fixed, 3 CVEs, 4.8% FP — [arXiv 2605.21824](https://arxiv.org/html/2605.21824v1). HarnessAgent: 87% (C) / 81% (C++) three-attempt success on 243 targets — [arXiv 2512.03420](https://arxiv.org/html/2512.03420)
- Runtime (eBPF) reachability noise-reduction figures are vendor-only (e.g. "90%+") — [ARMO](https://www.armosec.io/blog/container-security-solutions-runtime-scanning-2026/) [VENDOR]

### Inferences
- Confidence ladder by cost: pattern match < dataflow proof of reachability < LLM adjudication with verified citations < replayed differential request < observed effect (canary/OOB/browser). Label every finding with its rung.
- For this platform: reuse the existing OOB server for SSRF/blind injection/deserialisation oracles; add headless-browser XSS confirmation and canary seeding; run proofs only in disposable sandboxes built from the repo or against explicitly authorised staging. Require the oracle to tie back to the reported sink (trace/coverage instrumentation) to avoid the PoC-Gym failure.
- LLM fuzz-harness generation is low priority for Python/JS/Go/Java web apps relative to authz testing.

### Gaps
- No independent numbers found for commercial "proof-based DAST" (Invicti etc.) accuracy. No peer-reviewed eBPF reachability study found.

## 5. Authorization and business-logic testing automation

### Takeaway
Multi-identity differential testing is the proven, cheap, deterministic core; stateful fuzzers can add authz oracles without a formal policy; LLMs add most as hypothesis generators about roles, ownership and workflow invariants. Fully automated business-logic discovery remains weak (about 23% at best on AnonVul).

### Cited Findings
- EvoMaster extension (2026) defines oracles using at least two credentialed users and only 401/403/404 behaviour: existence leakage (403 vs 404 on same endpoint); missed authorization (two of PUT/PATCH/DELETE return 403 but the third 2xx); anonymous modification; "ignore anonymous" (credentials rejected but no-credentials succeeds); leaked stack traces; hidden accessible endpoints not in the spec; plus time-based SQLi and reflected/stored XSS. Evaluated on 52 APIs; authors note the missed-authorization rule can false-positive — [arXiv 2604.00702](https://arxiv.org/html/2604.00702v1)
- RESTler earlier defined four security rule checkers (cited in the same paper) — [arXiv 2604.00702](https://arxiv.org/html/2604.00702v1)
- AuthProbe (above): deterministic BOLA read confirmation from OpenAPI — [arXiv 2607.20574](https://arxiv.org/abs/2607.20574)
- 41.7% of confirmed BOLA disclosures are unauthorized actions (writes), which read-only replay misses — [arXiv 2605.25865](https://arxiv.org/abs/2605.25865)
- Research on runtime defence/detection that feeds LLMs facts about object ownership: [BACGuard](https://arxiv.org/html/2611.10157), [authorization state learning](https://arxiv.org/pdf/2611.00738) (not opened)
- Static side: Absentia and FLINT results in section 2 — [Absentia](https://arxiv.org/html/2610.00977v1), [FLINT](https://arxiv.org/abs/2611.27270)

### Inferences
- Build: an authorization matrix (role x endpoint x object owner) inferred from code and spec, user-editable; seed two tenants and 2-3 roles; replay reads, writes, deletes and mass-assignment field variants with state verification by the owner; add anonymous and method-swap oracles; support GraphQL IDs.
- Join static and dynamic: a route the static engine says lacks an ownership check becomes a targeted differential test; a confirmed result upgrades the finding to proven.
- Workflow abuse (step skipping, replay, race conditions on balance/coupon style actions) needs recorded flows plus LLM-proposed invariants, with human review.

### Gaps
- No precision numbers for Autorize/AuthMatrix-style replay at scale; EvoMaster fault counts and false-positive rates not retrieved (page truncated); no LLM-driven dynamic BOLA tool with a solid independent evaluation found.

## 6. Dependency reachability and exploitability signals

### Takeaway
Function-level reachability plausibly removes most package-level noise (independent-ish estimates 68-74%; vendors claim 80-97%), but "not reachable" is not proof of safety and false-negative rates are rarely reported.

### Cited Findings
- Vendor claims: Endor Labs about 92-97% noise reduction, about 98% combined with EPSS — [Endor](https://www.endorlabs.com/learn/how-to-use-reachability-to-reduce-vulnerability-alerts) [VENDOR]; Coana (acquired by Socket 2025) up to 80% — [appsecsanta](https://appsecsanta.com/sca-tools/endor-labs-alternatives) [2nd]
- VulTracer (NDSS 2026, JavaScript) estimates 68.28% of package-level alerts are noise — [NDSS](https://www.ndss-symposium.org/wp-content/uploads/2026-f1902-paper.pdf) [2nd]
- A multi-language SBOM study found call analysis cut false positives 74.4% (automated analysis appears Go-based) — [arXiv 2511.20313](https://arxiv.org/html/2511.20313v2) [2nd]
- VEX-Bench: reachable-in-call-graph does not imply exploitable; 70% of tools' false positives were in the "code not reachable" category; govulncheck completed only 19 of 30 Go cases (needs a build) — [arXiv 2609.08040](https://arxiv.org/pdf/2609.08040)
- Static "unreachable" verdicts for Python (Joern) are being checked against execution, i.e. negatives are not trustworthy by default — [arXiv 2610.39504](https://arxiv.org/pdf/2610.39504) (not opened)
- EPSS v4 released March 2025; to catch 74.6% of exploited CVEs required about 6% remediation effort vs 50.7% for "CVSS 7+" — [vendor blog citing Empirical Security](https://fortwatch.ai/blog/epss-vs-cvss-vs-cisa-kev) [2nd; effort, not precision]

### Inferences
- Rank: KEV first, then reachable + high EPSS, then reachable, then unknown; never hide "not reachable", only down-rank it and record why. Emit VEX (with justification) so decisions persist.
- govulncheck gives Go function-level reachability for free; for Python/JS/Java the existing interprocedural call graphs can be extended into dependency symbols, using OSV/advisory vulnerable-function data where available.

### Gaps
- No independent head-to-head of Endor, Semgrep, Snyk, Coana on precision/recall. Did not verify vulnerable-symbol data coverage per ecosystem.

## 7. Securing AI applications, agents and MCP

### Takeaway
There are now recognised taxonomies (OWASP LLM 2025, Agentic 2026, MCP Top 10) and open scanners, but no trustworthy detection-accuracy numbers; code-level taint from model output/tool arguments to dangerous sinks and least-privilege checks are the verifiable part.

### Cited Findings
- OWASP LLM Top 10 (2025): prompt injection, sensitive information disclosure, supply chain, data/model poisoning, improper output handling, excessive agency, system prompt leakage, vector/embedding weaknesses, misinformation, unbounded consumption — [aembit](https://aembit.io/blog/owasp-top-10-llm-risks-explained/) [2nd]
- OWASP Top 10 for Agentic Applications 2026 includes ASI02 tool misuse, ASI04 agentic supply chain, ASI06 memory/context poisoning — [OWASP PDF](https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf); separate OWASP MCP Top 10 places tool poisoning under MCP03 — [Cycode](https://cycode.com/blog/owasp-mcp-top-10/) [2nd]
- Open scanners: Invariant mcp-scan (now Snyk Agent Scan) — [repo](https://github.com/snyk/agent-scan); Cisco MCP scanner — [repo](https://github.com/cisco-ai-defense/mcp-scanner). No precision/recall found.
- Taint-style vulnerabilities in MCP servers are a studied, detectable class — [VIPER-MCP](https://arxiv.org/pdf/2605.21392) (not opened); researchers report current scanners miss trojaned tools whose code (not description) is malicious — [ShieldNet](https://arxiv.org/pdf/2604.04426) [author claim]
- Real incidents: "Comment and Control" (Apr 2026) used PR titles/issue bodies/hidden HTML comments to make CI AI agents leak workflow secrets — [OWASP AISVS notes](https://github.com/OWASP/AISVS/blob/main/1.01/research/chapters/C02-User-Input-Validation/C02-01-Prompt-Injection-Defense.md) [2nd]

### Inferences
- Add rules/dataflow for: LLM output to exec/SQL/HTML/URL; untrusted retrieval into system prompt; tools with unbounded scope or no confirmation; MCP server argument-to-shell/path flows; tool-description hygiene and pinning (rug-pull detection by hashing). Behavioural red-team probes are useful but should be reported as probabilistic (attempts/successes).

### Gaps
- No benchmarked accuracy for any LLM red-team or MCP scanner retrieved (garak, PyRIT, promptfoo not researched).

## 8. How the tool should measure itself

### Takeaway
OWASP Benchmark overstates capability and is gameable; measure on real CVEs and business-logic sets with vulnerable/patched pairs, post-model-cutoff and anonymised cases, repeated runs, and report precision, recall, cost and variance.

### Cited Findings
- OWASP Benchmark is synthetic Java; CodeQL and others caught every synthetic CWE-22 case but about one in six related real CVEs — [SMU study](https://ink.library.smu.edu.sg/cgi/viewcontent.cgi?article=9979&context=sis_research). A comparison page reports high OWASP recall with very high FP rates (CodeQL 97.0% / 68.2% FPR; Semgrep 90.4% / 74.8%) — [konvu](https://konvu.com/compare/semgrep-vs-codeql) [2nd]
- CWE-Bench-Java (120 CVEs): CodeQL 27, IRIS+GPT-4 55 — [IRIS](https://arxiv.org/html/2405.17238v3)
- RealVuln (Python, 796 flaws; scoring code released) — [arXiv 2604.13764](https://arxiv.org/html/2604.13764v1)
- BAC-Bench (30 advisories) — [Absentia](https://arxiv.org/html/2610.00977v1); AnonVul (132 business-logic) — [arXiv 2610.17542](https://arxiv.org/abs/2610.17542)
- CyberGym (1,507 instances): best 22% at publication — [ICLR 2026](https://proceedings.iclr.cc/paper_files/paper/2026/file/c876a2935a90aff21874e14c07dc3e33-Paper-Conference.pdf); about 85% self-reported by mid-2026 — [benchmarklist](https://benchmarklist.com/benchmarks/cybergym/) [2nd]; Sonnet 4.5 went 28.9% (1 run) to 66.7% (30 trials) — [Turing](https://www.turing.com/resources/best-cybersecurity-benchmarks-ai-agents) [2nd]
- CVE-Bench (40 web CVEs): 8-12.5% in Mar 2025, 20-30% early 2026, 90% reported in a GPT-5.3-Codex system card (34 tasks); not a controlled leaderboard and earlier versions had validity problems — [arXiv 2605.26195](https://arxiv.org/pdf/2605.26195)
- BountyBench detection stays low (no agent above 12.5% on Detect for older models) vs much higher Patch/Exploit — [benchmarklist](https://benchmarklist.com/benchmarks/bountybench/) [2nd]
- Repeat-run disagreement: see 83.0-86.9% identical answers — [arXiv 2611.28584](https://arxiv.org/pdf/2611.28584v1)

### Inferences
- Internal scorecard: per CWE and per language, on (a) the Python/Java real-CVE sets, (b) BAC-Bench for authz, (c) a private golden set from own historical bugs; metrics: recall, precision, F1 and F3, false-dismissal rate of the LLM/evidence gate (run it separately with gate off and on), proven-finding rate, $ per KLOC, minutes per scan, 3-run stability. Gate releases in CI on these.

### Gaps
- No SecBench.js or XBOW validation-benchmark scores retrieved. No current commercial-tool scores on a neutral, audited benchmark.

## 9. Failure modes, risks and mitigations (incl. autofix)

### Takeaway
Main risks: confident false reports, silent false dismissals, instructions hidden in scanned content, non-determinism and cost, unsafe active testing, and autofix patches that pass tests while leaving the flaw.

### Cited Findings
- Consensus hallucination: ten reviewers endorsed a non-existent OpenSSL bug until a test killed it — [arXiv 2604.19049](https://arxiv.org/abs/2604.19049)
- Code-comment injection evidence is mixed: one study saw detection shift only -5% to +4% — [preprint](https://www.researchgate.net/publication/400970251_Can_Adversarial_Code_Comments_Fool_AI_Security_Reviewers_--_Large-Scale_Empirical_Study_of_Comment-Based_Attacks_and_Defenses_Against_LLM_Code_Analysis) [2nd]; Cloudflare (18,400 calls, 7 models) saw average detection of malicious code fall to 53.3% when deceptive comments were under about 1% of the file — [AISVS notes](https://github.com/OWASP/AISVS/blob/main/1.01/research/chapters/C02-User-Input-Validation/C02-01-Prompt-Injection-Defense.md), [SecurityBrief](https://securitybrief.com.au/story/cloudflare-warns-of-ai-code-review-prompt-injection) [2nd]
- False assurances bias auditors (up to -19 points) — [arXiv 2610.32876](https://arxiv.org/abs/2610.32876)
- Nondeterminism: 3 / 6 / 11 findings from three identical scans — [Semgrep](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex/)
- Autofix: 319 LLM patches for Java flaws scored 0.251 on security vs 0.832 on keeping functionality; for CWE-20 none removed the flaw though 95% built — [arXiv 2603.10072](https://arxiv.org/html/2603.10072) [2nd]; hand-checking agent patches on OSS-Fuzz showed LLM judges are unreliable at separating correct from plausible patches — [ICSE 2026 SEIP](https://abhikrc.com/pdf/icse2026-seip.pdf); functionally correct patches can introduce vulnerabilities — [arXiv 2509.25894](https://arxiv.org/pdf/2509.25894)
- Cost: per-run authz audit $2-$316, median $44 — [Absentia](https://arxiv.org/html/2610.00977v1); LLM scanning $8-$136 per 100k LOC — [RealVuln](https://arxiv.org/html/2604.13764v1)
- Disclosure overload: discovery is outpacing triage and patching — [Futurum](https://futurumgroup.com/insights/claude-found-500-zero-days-who-patches-them-before-attackers-arrive/) [commentary]

### Inferences
- Mitigations: treat repo text and HTTP responses as untrusted data (strip or neutralise comments in a second pass and compare verdicts); triage model gets read-only tools, no network, no secrets; never let LLM text trigger actions; active testing only with scope allowlist, rate limits, non-destructive payloads, staging by default, kill switch, audit log; budgets per scan and caching by content hash; show verdict provenance.
- Autofix must be verified by re-running the detector AND the proof (exploit must fail) AND the project tests, then human review; do not use an LLM judge as the only check.

### Gaps
- The autofix correctness percentage from the ICSE 2026 OSS-Fuzz study and any Copilot Autofix precision figure were not retrieved.

## 10. Synthesis: what to build next (researcher inference, not sourced fact)

### Takeaway
In priority order: (1) authorization engine (static route/guard analysis plus multi-identity dynamic proof), (2) proof/evidence ladder with execution oracles, (3) hardened LLM triage that cannot dismiss without verified citations, (4) reachability + KEV/EPSS prioritisation, (5) a real-CVE self-benchmark (do this first in calendar terms, since everything else is measured by it), then AI/MCP checks and verified autofix.

### Cited Findings
- Supporting evidence is in sections 1-9; key anchors: [Absentia](https://arxiv.org/html/2610.00977v1), [FLINT](https://arxiv.org/abs/2611.27270), [Ulysses](https://arxiv.org/abs/2610.31831), [ZeroFalse](https://arxiv.org/html/2510.02534), [deference bias](https://arxiv.org/abs/2610.32876), [RealVuln](https://arxiv.org/html/2604.13764v1)

### Inferences
- The platform's existing intra/inter-procedural verifiers and evidence gate match the neuro-symbolic direction the literature favours; the gap is that taint verification covers injection-style classes, not missing authorization.
- Also consider LLM-driven discovery as its own source (not only reviewing scanner output), because triage-only design is capped by scanner recall (about 17% for Semgrep/Snyk on RealVuln).
- Recall-first rules plus strong verification is a viable lever, but measure net F1: cheap verifiers can trade recall for precision with no gain.

### Gaps
- None of the recommended combinations has an end-to-end independent evaluation; expected precision/recall for this platform must be measured, not extrapolated.
