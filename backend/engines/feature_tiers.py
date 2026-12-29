"""Product feature tiers (ADR-014): what FortKnoxx stands behind, and how much.

  core          on by default, and backed by evidence: a benchmark in
                benchmarks/ or a test file that exercises the real behaviour.
  supported     works and is maintained. On by default only with evidence,
                usually "contract:<scanner>" (a real-binary test in
                tests/contract), or while listed in PENDING_CONTRACT.
  experimental  off by default, no support promise. Scanner flags default to
                False; non-scanner features need FORTKNOXX_EXPERIMENTAL.

tests/test_feature_tiers.py enforces this table against ScannerSettings, so
a new scanner flag cannot ship without being classified.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum

from fastapi import HTTPException, status


class Tier(str, Enum):
    CORE = "core"
    SUPPORTED = "supported"
    EXPERIMENTAL = "experimental"


@dataclass(frozen=True)
class Feature:
    tier: Tier
    evidence: tuple[str, ...] = ()  # "benchmark:<dataset>" or "test:<path under backend/>"
    note: str = ""


C, S, X = Tier.CORE, Tier.SUPPORTED, Tier.EXPERIMENTAL

# Keys are ScannerSettings flags, or "feature:<name>" for non-scanner features.
FEATURES: dict[str, Feature] = {
    # --- Core: the product focus (dataflow SAST, supply chain, CI, API authz) ---
    "enable_semgrep": Feature(
        C, ("benchmark:owasp_benchmark", "benchmark:security_eval", "benchmark:juliet_java")
    ),
    "enable_bandit": Feature(C, ("benchmark:security_eval",)),
    "enable_ci_workflow_scanner": Feature(C, ("test:tests/test_ci_workflow_scanner.py",)),
    "enable_dependency_confusion_scanner": Feature(C, ("test:tests/test_dependency_confusion_scanner.py",)),
    "enable_agent_skill_scanner": Feature(C, ("test:tests/test_sie_scanners.py",)),
    "feature:dataflow_verifier": Feature(
        C,
        (
            "benchmark:owasp_benchmark",
            "benchmark:juliet_java",
            "test:tests/test_dataflow_python.py",
            "test:tests/test_dataflow_python_soundness.py",
            "test:tests/test_dataflow_js_soundness.py",
            "test:tests/test_dataflow_go_soundness.py",
        ),
    ),
    "feature:access_suite": Feature(
        C, ("test:tests/api_testing/test_access_runner.py",), "BOLA/BFLA proofs; live benchmark pending"
    ),
    "feature:mcp_server": Feature(C, ("test:../apps/mcp-server/tests/test_mcp_tools.py",)),
    # --- Supported: maintained wrappers; contract tests owed (step 5) ---
    "enable_gosec": Feature(S, ("contract:gosec",), note="no Go dataset in benchmarks/ yet"),
    "enable_gitleaks": Feature(S, ("contract:gitleaks",)),
    "enable_trufflehog": Feature(S, ("contract:trufflehog",)),
    "enable_trivy": Feature(S, ("contract:trivy",)),
    "enable_grype": Feature(S, ("contract:grype",)),
    "enable_checkov": Feature(S, ("contract:checkov",)),
    "enable_eslint": Feature(S, ("contract:eslint",)),
    "enable_brakeman": Feature(S),
    "enable_njsscan": Feature(S, ("contract:njsscan",)),
    "enable_cross_file": Feature(
        X,
        ("test:tests/cross_file/test_rules.py",),
        "taint across files, FortKnoxx rules only; no accuracy claim; misses .js to .ts and ORM or queue flows",
    ),
    "enable_shellcheck": Feature(S, ("contract:shellcheck",)),
    "enable_hadolint": Feature(S, ("contract:hadolint",)),
    "enable_pip_audit": Feature(S, ("contract:pip_audit",)),
    "enable_npm_audit": Feature(S, ("contract:npm_audit",)),
    "enable_syft": Feature(S, ("contract:syft",)),
    "enable_nuclei": Feature(
        S, note="off by default: its file templates overlap with the secret and code scanners"
    ),
    "enable_snyk": Feature(S, ("contract:snyk",)),
    "enable_spotbugs": Feature(S),
    "enable_osv_scanner": Feature(S, ("contract:osv_scanner",)),
    "enable_zap": Feature(S, note="off by default: pattern guesses on files; ZAP DAST tests the app"),
    "enable_api_fuzzer": Feature(
        S, ("contract:api_fuzzer",), note="off by default: pattern guesses on files"
    ),
    "enable_business_logic_scanner": Feature(S),
    "enable_auth_scanner": Feature(S, ("contract:auth_scanner",)),
    "enable_codeql": Feature(S, note="off by default: needs a database build"),
    "enable_zap_dast": Feature(
        S, ("test:tests/test_scanner_broker_client.py",), "runs via apps/scanner-broker"
    ),
    "enable_schemathesis": Feature(S, ("test:tests/test_schemathesis_scanner.py",)),
    "enable_kics": Feature(S, ("contract:kics",)),
    "enable_pyre": Feature(S, ("contract:pyre",), note="type checker"),
    "enable_horusec": Feature(S, ("contract:horusec",)),
    "enable_pylint": Feature(S, ("contract:pylint",), note="code quality, not security"),
    "enable_radon": Feature(S, ("contract:radon",), note="code quality, not security"),
    "enable_sqlfluff": Feature(S, ("contract:sqlfluff",), note="code quality, not security"),
    "enable_pydeps": Feature(S, note="code quality, not security"),
    "enable_flake8": Feature(S, ("contract:flake8",), note="code quality, not security"),
    # --- Experimental: outside the product focus; off by default ---
    "enable_llm_security_scanner": Feature(X, note="LLM prompt-injection testing"),
    "enable_garak": Feature(X),
    "enable_promptfoo": Feature(X),
    "enable_prowler": Feature(X, note="CNAPP"),
    "enable_kube_bench": Feature(X, note="CNAPP"),
    "enable_kube_hunter": Feature(X, note="CNAPP"),
    "enable_kubescape": Feature(X, note="CNAPP"),
    "enable_cyclonedx": Feature(X, note="generates an SBOM, produces no findings; not wired into scans"),
    "enable_license_scanner": Feature(
        X, note="npm-only (license-checker needs node_modules); not wired into scans"
    ),
    "feature:recording_proxy": Feature(X, note="listen-mode capture proxy (ADR-011)"),
    "feature:oob_server": Feature(
        X, note="apps/oob-server; a live scan may ask it for callback addresses; the injection proofs do"
    ),
    "feature:injection_proofs": Feature(
        X, note="ADR-026: proofs of SQL, command, template and XML injection, SSRF, traversal, redirect, XSS"
    ),
    "feature:request_builder": Feature(
        X, note="ADR-023: creates and updates built from the API description; off unless switched on"
    ),
    "feature:agent_compose": Feature(
        X,
        note="ADR-027: an agent run composes read requests through a gate; proofs decide injection hypotheses",
    ),
    "feature:image_scan": Feature(
        X, note="ADR-032: Trivy on a container image pulled from an allow-listed registry; public images only"
    ),
    "feature:test_report": Feature(
        X, note="ADR-028: one automated run as HTML, PDF and JSON; draft and signed; not a penetration test"
    ),
    "feature:access_policy": Feature(
        X, note="ADR-024: declared expected access; off: scans judge as before and say verdicts are inferred"
    ),
    "feature:oauth_checks": Feature(X, note="engines/api_testing/checks/oauth_*; not wired into scans"),
    "feature:graphql_checks": Feature(
        X, note="gql_* checks; a scan runs them only with FORTKNOXX_EXPERIMENTAL=graphql_checks"
    ),
    "feature:form_write_checks": Feature(
        S,
        ("test:tests/api_testing/test_form_writes.py",),
        note="FK-BL015/016 change data through HTML forms and put it back; never on production. On by default "
        "by the owner's decision (2026-12-23) although proven on a fake app only; see benchmarks/dast/README.md",
    ),
    "feature:request_seeds": Feature(
        S,
        ("test:tests/api_testing/test_request_seeds.py",),
        note="requests for ZAP built from handler source; bodies only in an attacking scan off production",
    ),
    "feature:own_update_checks": Feature(
        S,
        ("test:tests/api_testing/test_own_update.py",),
        note="FK-BL013 sets a quantity/price of the test user's own object to -1 and puts it back; never on "
        "production. Proven on crAPI (orders), see benchmarks/dast/README.md",
    ),
    "feature:shared_data_checks": Feature(
        S,
        ("test:tests/api_testing/test_shared_data.py",),
        note="FK-SDE004 reads only; confirmed needs both the other test user's e-mail and a private object id",
    ),
    "feature:agent_pentest": Feature(
        X,
        note="a model chooses which access-control checks to run; the proof protocol decides them (ADR-018)",
    ),
    "feature:notifications": Feature(
        X,
        note="Slack, Teams, email, webhook and Jira messages (ADR-031); not yet run against a real service. "
        "No message means nothing was learned, not that a scan passed. Jira issues are commented on, "
        "never moved or closed, and their status changes nothing here",
    ),
    "feature:sso": Feature(
        X,
        note="ADR-030: OIDC sign-in; off unless configured; run against Keycloak only, without MFA. "
        "One issuer, no SCIM, no sign-out at the provider",
    ),
    "feature:fix_pull_requests": Feature(
        X,
        note="opens a draft pull request with a patch one scanner no longer reports (ADR-034); not yet run "
        "against GitHub or GitLab. No tests of the repository are run, and nothing is ever merged",
    ),
    "feature:browser_login": Feature(
        X,
        note="ADR-025: test users sign in through Chromium; one-time codes (TOTP) only. No captcha, passkey, push, "
        "SMS or e-mail codes; not yet run against a real identity provider",
    ),
    "feature:browser_crawl": Feature(
        X,
        note="ADR-025: a live scan drives Chromium through the application and holds back every write. One "
        "origin only; no form is submitted; on Juice Shop it found routes but did not raise the score",
    ),
    "feature:client_xss": Feature(
        X,
        note="ADR-025: confirmed only when injected script ran in Chromium and a control did not. Query and hash "
        "parameters the crawl saw, as a visitor; no stored XSS, no POST bodies, never on production",
    ),
    "feature:llm_api_checks": Feature(X, note="engines/api_testing/checks/llm_*; not wired into scans"),
}

# Default-on supported scanners that still owe a contract test (tests/contract).
# tests fail if a default-on supported scanner has neither evidence nor an entry here.
PENDING_CONTRACT: frozenset[str] = frozenset(
    {
        # Mirrors scanner_contracts.cases.NO_CONTRACT_YET (reasons live there).
        "enable_brakeman",
        "enable_spotbugs",
        "enable_pydeps",
        "enable_business_logic_scanner",
    }
)

EXPERIMENTAL_ENV = "FORTKNOXX_EXPERIMENTAL"


def tier_of(key: str) -> Tier | None:
    feature = FEATURES.get(key)
    return feature.tier if feature else None


def experimental_enabled(name: str, env: dict[str, str] | None = None) -> bool:
    """FORTKNOXX_EXPERIMENTAL is a comma list of feature names, or 'all'."""
    raw = (os.environ if env is None else env).get(EXPERIMENTAL_ENV, "")
    enabled = {v.strip() for v in raw.split(",") if v.strip()}
    return "all" in enabled or name in enabled


def require_experimental(name: str):
    """FastAPI dependency: the route does not exist unless the feature is switched on."""
    if FEATURES.get(f"feature:{name}", Feature(C)).tier is not Tier.EXPERIMENTAL:
        raise ValueError(f"{name} is not an experimental feature")

    def _dep() -> None:
        if not experimental_enabled(name):
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"experimental feature {name!r} is not enabled")

    return _dep
