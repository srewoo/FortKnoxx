"""
Settings Models for FortKnoxx
Stores configuration and API keys in MongoDB
"""

from datetime import UTC, datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from settings.experimental_scanners import ExperimentalScanners, ExperimentalScannerUpdates


class SettingCategory(str, Enum):
    """Categories for different types of settings"""
    LLM_API_KEYS = "llm_api_keys"
    SCANNER_CONFIG = "scanner_config"
    SYSTEM = "system"
    GIT_INTEGRATIONS = "git_integrations"


class GitProvider(str, Enum):
    """Supported Git providers"""
    GITHUB = "github"
    GITLAB = "gitlab"


class GitIntegration(BaseModel):
    """Model for a Git provider integration"""
    provider: GitProvider
    name: str = Field(..., description="Display name for this integration")
    access_token: str | None = Field(default=None, description="Personal access token or OAuth token")
    base_url: str | None = Field(default=None, description="Base URL for self-hosted instances (e.g., GitLab Enterprise)")
    is_connected: bool = Field(default=False, description="Whether the integration is active")
    username: str | None = Field(default=None, description="Connected username/org")
    webhook_secret: str | None = Field(default=None, description="Secret for webhook verification")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    class Config:
        json_schema_extra = {
            "example": {
                "provider": "github",
                "name": "My GitHub",
                "access_token": "ghp_...",
                "base_url": None,
                "is_connected": True,
                "username": "myorg",
                "webhook_secret": "whsec_..."
            }
        }


class GitRepository(BaseModel):
    """Model for a connected Git repository"""
    repo_id: str = Field(..., description="Unique repository identifier")
    provider: GitProvider
    full_name: str = Field(..., description="Full repository name (e.g., owner/repo)")
    name: str = Field(..., description="Repository name")
    owner: str = Field(..., description="Repository owner")
    clone_url: str = Field(..., description="URL to clone the repository")
    default_branch: str = Field(default="main", description="Default branch name")
    private: bool = Field(default=False, description="Whether the repo is private")
    auto_scan: bool = Field(default=False, description="Auto-scan on push events")
    last_scanned: datetime | None = Field(default=None, description="Last scan timestamp")
    added_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    class Config:
        json_schema_extra = {
            "example": {
                "repo_id": "github_12345",
                "provider": "github",
                "full_name": "myorg/myrepo",
                "name": "myrepo",
                "owner": "myorg",
                "clone_url": "https://github.com/myorg/myrepo.git",
                "default_branch": "main",
                "private": False,
                "auto_scan": True
            }
        }


class APIKeySetting(BaseModel):
    """Model for API key settings"""
    openai_api_key: str | None = Field(default=None, description="OpenAI API key for GPT models")
    anthropic_api_key: str | None = Field(default=None, description="Anthropic API key for Claude models")
    gemini_api_key: str | None = Field(default=None, description="Google Gemini API key")
    github_token: str | None = Field(default=None, description="GitHub token for better rate limits")
    snyk_token: str | None = Field(default=None, description="Snyk authentication token")

    class Config:
        json_schema_extra = {
            "example": {
                "openai_api_key": "sk-...",
                "anthropic_api_key": "sk-ant-...",
                "gemini_api_key": "AI...",
                "github_token": "ghp_...",
                "snyk_token": "..."
            }
        }


class Setting(BaseModel):
    """Generic setting document"""
    setting_id: str = Field(default_factory=lambda: f"setting_{datetime.now(UTC).timestamp()}")
    category: SettingCategory
    key: str = Field(..., description="Setting key/name")
    value: Any = Field(..., description="Setting value (can be any type)")
    encrypted: bool = Field(default=False, description="Whether the value is encrypted")
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = Field(default=None, description="User who last updated this setting")

    class Config:
        json_schema_extra = {
            "example": {
                "setting_id": "setting_1234567890",
                "category": "llm_api_keys",
                "key": "openai_api_key",
                "value": "sk-...",
                "encrypted": True,
                "updated_at": "2025-12-01T00:00:00Z",
                "updated_by": "admin"
            }
        }


class GitIntegrationStatus(BaseModel):
    """Status of a Git integration (without sensitive data)"""
    provider: GitProvider
    name: str
    is_connected: bool
    username: str | None = None
    base_url: str | None = None
    has_webhook: bool = False
    updated_at: datetime | None = None


class SettingsResponse(BaseModel):
    """Response model for settings API"""
    llm_api_keys: dict[str, bool] = Field(
        default_factory=dict,
        description="Status of LLM API keys (key: is_set)"
    )
    scanner_settings: Optional['ScannerSettings'] = Field(
        default=None,
        description="All scanner enable/disable settings"
    )
    ai_scanner_settings: dict[str, bool] = Field(
        default_factory=dict,
        description="DEPRECATED: Use scanner_settings instead"
    )
    scanner_config: dict[str, Any] = Field(
        default_factory=dict,
        description="Scanner configurations"
    )
    system: dict[str, Any] = Field(
        default_factory=dict,
        description="System settings"
    )
    git_integrations: list[GitIntegrationStatus] = Field(
        default_factory=list,
        description="Connected Git provider integrations"
    )

    class Config:
        json_schema_extra = {
            "example": {
                "llm_api_keys": {
                    "openai_api_key": True,
                    "anthropic_api_key": False,
                    "gemini_api_key": True,
                    "github_token": True,
                    "snyk_token": False
                },
                "scanner_config": {},
                "system": {},
                "git_integrations": [
                    {
                        "provider": "github",
                        "name": "My GitHub",
                        "is_connected": True,
                        "username": "myorg",
                        "has_webhook": True
                    }
                ]
            }
        }


class ScannerSettings(ExperimentalScanners):
    """Settings for all security scanners - user can enable/disable each scanner"""

    # Core Security Scanners (SAST)
    enable_semgrep: bool = Field(default=True, description="Semgrep - Multi-language SAST")
    enable_bandit: bool = Field(default=True, description="Bandit - Python security scanner (all severities, LOW included)")
    enable_gitleaks: bool = Field(default=True, description="Gitleaks - Secret detection")
    enable_trufflehog: bool = Field(default=True, description="TruffleHog - Secret scanning")
    enable_trivy: bool = Field(default=True, description="Trivy - Vulnerability scanner")
    enable_grype: bool = Field(default=True, description="Grype - Vulnerability detection")
    enable_checkov: bool = Field(default=True, description="Checkov - IaC security")
    enable_eslint: bool = Field(default=True, description="ESLint - JavaScript/TypeScript security")
    enable_brakeman: bool = Field(default=True, description="Brakeman - Ruby on Rails SAST")
    enable_njsscan: bool = Field(default=True, description="njsscan - JavaScript/Node.js/React Native SAST")

    # Quality Scanners
    enable_pylint: bool = Field(default=True, description="Pylint - Python quality")
    enable_flake8: bool = Field(default=True, description="Flake8 - Python style")
    enable_radon: bool = Field(default=True, description="Radon - Complexity analysis")
    enable_shellcheck: bool = Field(default=True, description="ShellCheck - Shell script analysis")
    enable_hadolint: bool = Field(default=True, description="Hadolint - Dockerfile linter")
    enable_sqlfluff: bool = Field(default=True, description="SQLFluff - SQL linter")
    enable_pydeps: bool = Field(default=True, description="Pydeps - Dependency analysis")

    # Compliance Scanners
    enable_pip_audit: bool = Field(default=True, description="pip-audit - Python dependency audit")
    enable_npm_audit: bool = Field(default=True, description="npm-audit - Node.js dependency audit")
    enable_syft: bool = Field(default=True, description="Syft - SBOM generation")

    # Advanced Scanners
    enable_nuclei: bool = Field(default=False, description="Nuclei's file templates: private keys, credentials, risky code")
    enable_codeql: bool = Field(default=False, description="CodeQL - Semantic analysis (requires setup)")

    # High-Value Scanners
    enable_snyk: bool = Field(default=True, description="Snyk - Modern dependency scanner")
    enable_gosec: bool = Field(default=True, description="Gosec - Go security")
    enable_spotbugs: bool = Field(default=True, description="SpotBugs - Java bytecode analysis")
    enable_pyre: bool = Field(default=True, description="Pyre - Python type checker")
    enable_horusec: bool = Field(default=True, description="Horusec - Multi-language SAST")

    # Web & API Security
    enable_zap: bool = Field(default=False, description="Web security patterns in files (guesses; use ZAP DAST)")
    enable_zap_dast: bool = Field(default=False, description="OWASP ZAP DAST - Dynamic scanning (requires Docker)")
    enable_api_fuzzer: bool = Field(default=False, description="API patterns in files (guesses; sends no requests)")

    # ZAP DAST tunables (UI-editable). All optional — defaults match the
    # SpiderConfig dataclass over in scanners/zap/config.py.
    zap_spider_max_depth: int = Field(default=5, description="ZAP spider max link depth")
    zap_spider_max_duration_minutes: int = Field(default=5, description="ZAP spider time cap (minutes)")
    zap_spider_threads: int = Field(default=2, description="ZAP spider thread count")
    zap_spider_scope_includes: list[str] = Field(default_factory=list, description="Regex allowlist of URLs to crawl")
    zap_spider_scope_excludes: list[str] = Field(default_factory=list, description="Regex denylist of URLs to skip")
    zap_enable_ajax_spider: bool = Field(default=False, description="Force AJAX spider on (auto-detected for SPAs)")
    zap_ajax_max_duration_minutes: int = Field(default=5, description="AJAX spider time cap (minutes)")
    zap_openapi_auto_discover: bool = Field(default=True, description="Probe /openapi.json /swagger.json /api-docs on the target")
    zap_session_dir: str | None = Field(default=None, description="Persist session here to reuse spider results across runs")

    # AI-Powered Scanners
    enable_business_logic_scanner: bool = Field(default=True, description="Business logic flaw detection")
    enable_llm_security_scanner: bool = Field(default=False, description="LLM prompt injection testing (experimental, ADR-014)")
    enable_auth_scanner: bool = Field(default=True, description="Authentication vulnerability scanner")

    enable_osv_scanner: bool = Field(default=True, description="osv-scanner - Multi-ecosystem CVE database")
    enable_cyclonedx: bool = Field(default=False, description="CycloneDX SBOM (experimental: not wired into scans; SBOMs come from Syft)")
    enable_license_scanner: bool = Field(default=False, description="License compliance (experimental: not wired into scans; Syft covers licences)")
    enable_schemathesis: bool = Field(default=False, description="Schemathesis - OpenAPI property-based fuzzing (requires base_url)")
    enable_garak: bool = Field(default=False, description="garak - LLM red-team probes (requires model creds)")
    enable_promptfoo: bool = Field(default=False, description="promptfoo - LLM prompt regression eval")
    enable_prowler: bool = Field(default=False, description="Prowler - Cloud security audit (requires cloud creds)")
    enable_kube_bench: bool = Field(default=False, description="kube-bench - K8s CIS benchmark")
    enable_kube_hunter: bool = Field(default=False, description="kube-hunter - K8s runtime probing")
    # SIE P2/P3 scanners. KICS / Kubescape need their binaries; the agent-skill
    # scanner uses Cisco skill-scanner when installed, built-in checks otherwise.
    enable_kics: bool = Field(default=False, description="KICS - IaC misconfiguration scanner (Checkmarx)")
    enable_kubescape: bool = Field(default=False, description="Kubescape - Kubernetes manifest/Helm posture")
    enable_agent_skill_scanner: bool = Field(
        default=True, description="AI agent skills & MCP config scanner (Cisco skill-scanner + built-in rules)"
    )
    enable_ci_workflow_scanner: bool = Field(
        default=True, description="CI workflow security (zizmor for GitHub Actions + built-in GitLab/Jenkins rules)"
    )
    enable_dependency_confusion_scanner: bool = Field(
        default=True, description="Dependency confusion config lint (pip, npm, NuGet, Maven/Gradle)"
    )
    # Off by default: the lookup sends internal package names to the registry.
    dependency_confusion_registry_lookup: bool = Field(
        default=False, description="Ask public registries whether internal package names are unclaimed"
    )
    dependency_confusion_mirrors: dict[str, str] = Field(
        default_factory=dict, description="Registry mirrors for the unclaimed-name check, e.g. {'npm': url, 'pypi': url}"
    )

    # Extended scanner config inputs (non-secret). Secrets (LLM keys, cloud
    # creds, kubeconfig) are taken from the API-key store / ambient env, not
    # stored here. These tunables tell each runtime scanner WHAT to target.
    schemathesis_base_url: str | None = Field(default=None, description="Schemathesis: base URL of the running API to fuzz")
    prowler_provider: str = Field(default="aws", description="Prowler: cloud provider (aws | gcp | azure)")
    garak_model_type: str = Field(default="openai", description="garak: model type (openai | huggingface | ...)")
    garak_model_name: str = Field(default="gpt-3.5-turbo", description="garak: model name to probe")
    kube_bench_targets: str = Field(default="node", description="kube-bench: CIS targets (e.g. node, master, etcd)")
    kube_hunter_remote: str | None = Field(default=None, description="kube-hunter: remote target host/IP (None = local cluster)")

    class Config:
        json_schema_extra = {
            "example": {
                "enable_semgrep": True,
                "enable_bandit": True,
                "enable_zap_dast": False,
                "enable_api_fuzzer": True
            }
        }


class AIScannerSettings(BaseModel):
    """DEPRECATED: Use ScannerSettings instead. Kept for backwards compatibility."""
    enable_business_logic_scanner: bool = Field(default=True, description="Enable business logic flaw detection")
    enable_llm_security_scanner: bool = Field(default=False, description="Enable LLM prompt injection testing (experimental, ADR-014)")
    enable_auth_scanner: bool = Field(default=True, description="Enable authentication vulnerability scanner")

    class Config:
        json_schema_extra = {
            "example": {
                "enable_business_logic_scanner": True,
                "enable_llm_security_scanner": True,
                "enable_auth_scanner": False
            }
        }


class UpdateScannerSettingsRequest(ExperimentalScannerUpdates):
    """Request model for updating scanner settings - any scanner can be enabled/disabled"""
    # Core Security Scanners
    enable_semgrep: bool | None = None
    enable_bandit: bool | None = None
    enable_gitleaks: bool | None = None
    enable_trufflehog: bool | None = None
    enable_trivy: bool | None = None
    enable_grype: bool | None = None
    enable_checkov: bool | None = None
    enable_eslint: bool | None = None
    enable_brakeman: bool | None = None
    enable_njsscan: bool | None = None

    # Quality Scanners
    enable_pylint: bool | None = None
    enable_flake8: bool | None = None
    enable_radon: bool | None = None
    enable_shellcheck: bool | None = None
    enable_hadolint: bool | None = None
    enable_sqlfluff: bool | None = None
    enable_pydeps: bool | None = None

    # Compliance Scanners
    enable_pip_audit: bool | None = None
    enable_npm_audit: bool | None = None
    enable_syft: bool | None = None

    # Advanced Scanners
    enable_nuclei: bool | None = None
    enable_codeql: bool | None = None

    # High-Value Scanners
    enable_snyk: bool | None = None
    enable_gosec: bool | None = None
    enable_spotbugs: bool | None = None
    enable_pyre: bool | None = None
    enable_horusec: bool | None = None

    # Web & API Security
    enable_zap: bool | None = None
    enable_zap_dast: bool | None = None
    enable_api_fuzzer: bool | None = None

    # AI-Powered Scanners
    enable_business_logic_scanner: bool | None = None
    enable_llm_security_scanner: bool | None = None
    enable_auth_scanner: bool | None = None

    enable_osv_scanner: bool | None = None
    enable_cyclonedx: bool | None = None
    enable_license_scanner: bool | None = None
    enable_schemathesis: bool | None = None
    enable_garak: bool | None = None
    enable_promptfoo: bool | None = None
    enable_prowler: bool | None = None
    enable_kube_bench: bool | None = None
    enable_kube_hunter: bool | None = None
    enable_kics: bool | None = None
    enable_kubescape: bool | None = None
    enable_agent_skill_scanner: bool | None = None
    enable_ci_workflow_scanner: bool | None = None
    enable_dependency_confusion_scanner: bool | None = None
    dependency_confusion_registry_lookup: bool | None = None
    dependency_confusion_mirrors: dict[str, str] | None = None

    # Extended scanner config inputs (non-secret)
    schemathesis_base_url: str | None = None
    prowler_provider: str | None = None
    garak_model_type: str | None = None
    garak_model_name: str | None = None
    kube_bench_targets: str | None = None
    kube_hunter_remote: str | None = None


class UpdateAIScannerSettingsRequest(BaseModel):
    """DEPRECATED: Use UpdateScannerSettingsRequest instead. Kept for backwards compatibility."""
    enable_business_logic_scanner: bool | None = None
    enable_llm_security_scanner: bool | None = None
    enable_auth_scanner: bool | None = None


class UpdateAPIKeysRequest(BaseModel):
    """Request model for updating API keys"""
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    github_token: str | None = None
    snyk_token: str | None = None

    class Config:
        json_schema_extra = {
            "example": {
                "openai_api_key": "sk-...",
                "anthropic_api_key": "sk-ant-...",
                "gemini_api_key": "AI...",
                "github_token": "ghp_...",
                "snyk_token": "..."
            }
        }


class ConnectGitIntegrationRequest(BaseModel):
    """Request model for connecting a Git provider"""
    provider: GitProvider
    name: str = Field(..., description="Display name for this integration")
    access_token: str = Field(..., description="Personal access token")
    base_url: str | None = Field(default=None, description="Base URL for self-hosted (e.g., https://gitlab.company.com)")

    class Config:
        json_schema_extra = {
            "example": {
                "provider": "github",
                "name": "My GitHub Account",
                "access_token": "ghp_xxxxxxxxxxxx",
                "base_url": None
            }
        }


class AddRepositoryRequest(BaseModel):
    """Request model for adding a repository to scan"""
    provider: GitProvider
    repo_url: str = Field(..., description="Repository URL (e.g., https://github.com/owner/repo)")
    auto_scan: bool = Field(default=False, description="Enable auto-scan on push")
    branch: str | None = Field(default=None, description="Branch to scan (defaults to default branch)")
    access_token: str | None = Field(default=None, description="Access token for private repos (optional for public repos)")
    is_public: bool = Field(default=False, description="Whether this is a public repository (no token required)")

    class Config:
        json_schema_extra = {
            "example": {
                "provider": "github",
                "repo_url": "https://github.com/myorg/myrepo",
                "auto_scan": True,
                "branch": "main",
                "is_public": True
            }
        }


class WebhookEvent(BaseModel):
    """Model for incoming webhook events"""
    provider: GitProvider
    event_type: str = Field(..., description="Event type (e.g., push, pull_request)")
    repository: str = Field(..., description="Repository full name")
    branch: str = Field(..., description="Branch name")
    commit_sha: str | None = None
    sender: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


# Resolve forward references
SettingsResponse.model_rebuild()
