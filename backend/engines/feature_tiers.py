"""Product feature tiers (ADR-014): what FortKnoxx stands behind, and how much.

  core          on by default, and backed by evidence: a benchmark in
                benchmarks/ or a test file that exercises the real behaviour.
  supported     works and is maintained; may be on by default only while it
                is listed in PENDING_CONTRACT, which step 5 (wrapper contract
                tests) has to empty.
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
    "enable_semgrep": Feature(C, ("benchmark:owasp_benchmark", "benchmark:security_eval", "benchmark:juliet_java")),
    "enable_bandit": Feature(C, ("benchmark:security_eval",)),
    "enable_ci_workflow_scanner": Feature(C, ("test:tests/test_ci_workflow_scanner.py",)),
    "enable_dependency_confusion_scanner": Feature(C, ("test:tests/test_dependency_confusion_scanner.py",)),
    "enable_agent_skill_scanner": Feature(C, ("test:tests/test_sie_scanners.py",)),
    "feature:dataflow_verifier": Feature(C, ("benchmark:owasp_benchmark", "benchmark:juliet_java")),
    "feature:access_suite": Feature(C, ("test:tests/api_testing/test_access_runner.py",), "BOLA/BFLA proofs; live benchmark pending"),
    "feature:mcp_server": Feature(C, ("test:../apps/mcp-server/tests/test_mcp_tools.py",)),
    # --- Supported: maintained wrappers; contract tests owed (step 5) ---
    "enable_gosec": Feature(S, note="no Go dataset in benchmarks/ yet"),
    "enable_gitleaks": Feature(S), "enable_trufflehog": Feature(S), "enable_trivy": Feature(S),
    "enable_grype": Feature(S), "enable_checkov": Feature(S), "enable_eslint": Feature(S),
    "enable_brakeman": Feature(S), "enable_njsscan": Feature(S), "enable_shellcheck": Feature(S),
    "enable_hadolint": Feature(S), "enable_pip_audit": Feature(S), "enable_npm_audit": Feature(S),
    "enable_syft": Feature(S), "enable_nuclei": Feature(S), "enable_snyk": Feature(S),
    "enable_spotbugs": Feature(S), "enable_osv_scanner": Feature(S), "enable_cyclonedx": Feature(S),
    "enable_license_scanner": Feature(S), "enable_zap": Feature(S), "enable_api_fuzzer": Feature(S),
    "enable_business_logic_scanner": Feature(S), "enable_auth_scanner": Feature(S),
    "enable_codeql": Feature(S, note="off by default: needs a database build"),
    "enable_zap_dast": Feature(S, ("test:tests/test_scanner_broker_client.py",), "runs via apps/scanner-broker"),
    "enable_schemathesis": Feature(S, ("test:tests/test_schemathesis_scanner.py",)),
    "enable_kics": Feature(S),
    "enable_pyre": Feature(S, note="type checker"), "enable_horusec": Feature(S),
    "enable_pylint": Feature(S, note="code quality, not security"),
    "enable_radon": Feature(S, note="code quality, not security"),
    "enable_sqlfluff": Feature(S, note="code quality, not security"),
    "enable_pydeps": Feature(S, note="code quality, not security"),
    "enable_flake8": Feature(S, note="code quality, not security"),
    # --- Experimental: outside the product focus; off by default ---
    "enable_llm_security_scanner": Feature(X, note="LLM prompt-injection testing"),
    "enable_garak": Feature(X), "enable_promptfoo": Feature(X),
    "enable_prowler": Feature(X, note="CNAPP"), "enable_kube_bench": Feature(X, note="CNAPP"),
    "enable_kube_hunter": Feature(X, note="CNAPP"), "enable_kubescape": Feature(X, note="CNAPP"),
    "feature:recording_proxy": Feature(X, note="listen-mode capture proxy (ADR-011)"),
    "feature:oob_server": Feature(X, note="apps/oob-server"),
    "feature:oauth_checks": Feature(X, note="engines/api_testing/checks/oauth_*; not wired into scans"),
    "feature:graphql_checks": Feature(X, note="engines/api_testing/checks/gql_*; not wired into scans"),
    "feature:llm_api_checks": Feature(X, note="engines/api_testing/checks/llm_*; not wired into scans"),
}

# Default-on supported scanners that still owe a contract test. Step 5 drains
# this set; tests fail if a default-on supported scanner is missing from it.
PENDING_CONTRACT: frozenset[str] = frozenset({
    "enable_gosec", "enable_gitleaks", "enable_trufflehog", "enable_trivy", "enable_grype", "enable_checkov",
    "enable_eslint", "enable_brakeman", "enable_njsscan", "enable_shellcheck", "enable_hadolint",
    "enable_pip_audit", "enable_npm_audit", "enable_syft", "enable_nuclei", "enable_snyk",
    "enable_spotbugs", "enable_osv_scanner", "enable_cyclonedx", "enable_license_scanner",
    "enable_zap", "enable_api_fuzzer", "enable_business_logic_scanner", "enable_auth_scanner",
    "enable_pyre", "enable_horusec", "enable_pylint", "enable_radon", "enable_sqlfluff", "enable_pydeps",
    "enable_flake8",
})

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
