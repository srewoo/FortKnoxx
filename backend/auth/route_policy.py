"""Which permission every API route needs, and which repository it touches.

One table instead of a decorator per handler: a route missing from it is
refused (default deny) and tests/api/test_tenancy_routes.py fails.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    permission: str
    # How to find the repository a request is about:
    #   "repo"  path/query parameter repo_id (or asset_id)
    #   "scan"  scan_id -> scans;  "finding"  finding_id/vulnerability_id -> vulnerabilities
    #   None    no single repository in the URL (lists are filtered by the data layer)
    target: str | None = None
    default_tenant_only: bool = False


def _r(permission: str, target: str | None = None, **kw: bool) -> Rule:
    return Rule(permission, target, **kw)


REPO, SCAN, FINDING = "repo", "scan", "finding"

ROUTE_POLICY: dict[tuple[str, str], Rule] = {
    ("GET", "/api/auth/me"): _r("self:view"),
    ("GET", "/api/owasp/categories"): _r("self:view"),
    ("GET", "/api/scan-limits"): _r("self:view"),
    ("GET", "/api/policies"): _r("self:view"),
    ("GET", "/api/policies/active"): _r("self:view"),
    ("GET", "/api/policies/profiles/{profile_name}"): _r("self:view"),
    ("GET", "/api/scanners/health"): _r("self:view"),
    # Tenants and tokens
    ("GET", "/api/tenants"): _r("tenant:manage", default_tenant_only=True),
    ("POST", "/api/tenants"): _r("tenant:manage", default_tenant_only=True),
    ("PATCH", "/api/tenants/{tenant_id}"): _r("tenant:manage", default_tenant_only=True),
    ("GET", "/api/tokens"): _r("token:manage"),
    ("POST", "/api/tokens"): _r("token:manage"),
    ("POST", "/api/tokens/{token_id}/revoke"): _r("token:manage"),
    # Users, personal tokens and the audit trail (ADR-030)
    ("GET", "/api/users"): _r("user:list"),
    ("PATCH", "/api/users/{user_id}"): _r("user:update"),
    ("DELETE", "/api/users/{user_id}"): _r("user:delete"),
    ("GET", "/api/me/tokens"): _r("token:self"),
    ("POST", "/api/me/tokens"): _r("token:self"),
    ("POST", "/api/me/tokens/{token_id}/revoke"): _r("token:self"),
    ("GET", "/api/audit"): _r("audit:view"),
    # Repositories and assets
    ("GET", "/api/repositories"): _r("repo:view"),
    ("POST", "/api/repositories"): _r("repo:create"),
    ("GET", "/api/repositories/{repo_id}"): _r("repo:view", REPO),
    ("DELETE", "/api/repositories/{repo_id}"): _r("repo:delete", REPO),
    ("GET", "/api/repositories/{repo_id}/dast-target"): _r("repo:view", REPO),
    ("PUT", "/api/repositories/{repo_id}/dast-target"): _r("repo:update", REPO),
    ("PUT", "/api/repositories/{repo_id}/risk-context"): _r("repo:update", REPO),
    ("POST", "/api/repositories/{repo_id}/target-verification"): _r("repo:update", REPO),
    ("POST", "/api/repositories/{repo_id}/target-verification/check"): _r("repo:update", REPO),
    ("GET", "/api/repositories/{repo_id}/attack-surface"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/attack-chains"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/catalog"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/coverage"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/access-matrix"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/access-matrix/diff"): _r("scan:view", REPO),
    ("POST", "/api/repositories/{repo_id}/access-matrix/baseline"): _r("approval:create", REPO),
    # Expected access (ADR-024): a draft is an edit; activation is an approval.
    ("GET", "/api/repositories/{repo_id}/access-policy"): _r("scan:view", REPO),
    ("PUT", "/api/repositories/{repo_id}/access-policy/draft"): _r("repo:update", REPO),
    ("DELETE", "/api/repositories/{repo_id}/access-policy/draft"): _r("repo:update", REPO),
    ("POST", "/api/repositories/{repo_id}/access-policy/draft/from-scan"): _r("repo:update", REPO),
    ("POST", "/api/repositories/{repo_id}/access-policy/activate"): _r("approval:create", REPO),
    ("GET", "/api/repositories/{repo_id}/access-policy/export"): _r("repo:view", REPO),
    ("GET", "/api/repositories/{repo_id}/access-policy/results"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/pull-request-checks"): _r("repo:view", REPO),
    ("POST", "/api/repositories/{repo_id}/pull-request-checks"): _r("webhook:manage", REPO),
    ("DELETE", "/api/repositories/{repo_id}/pull-request-checks"): _r("webhook:manage", REPO),
    ("GET", "/api/assets"): _r("repo:view"),
    ("GET", "/api/assets/{asset_id}"): _r("repo:view", REPO),
    ("GET", "/api/assets/{asset_id}/history"): _r("scan:view", REPO),
    # Test identities hold credentials for the target application
    ("GET", "/api/repositories/{repo_id}/identities"): _r("identity:manage", REPO),
    ("POST", "/api/repositories/{repo_id}/identities"): _r("identity:manage", REPO),
    ("DELETE", "/api/repositories/{repo_id}/identities/{identity_id}"): _r("identity:manage", REPO),
    ("PATCH", "/api/repositories/{repo_id}/identities/{identity_id}"): _r("identity:manage", REPO),
    ("POST", "/api/repositories/{repo_id}/identities/{identity_id}/test"): _r("identity:manage", REPO),
    ("POST", "/api/repositories/{repo_id}/imports/har"): _r("scan:start", REPO),
    ("POST", "/api/repositories/{repo_id}/imports/postman"): _r("scan:start", REPO),
    ("POST", "/api/repositories/{repo_id}/proxy/start"): _r("scan:start", REPO),
    ("POST", "/api/repositories/{repo_id}/proxy/stop"): _r("scan:start", REPO),
    ("POST", "/api/repositories/{repo_id}/retest"): _r("scan:start", REPO),
    # Scans
    ("POST", "/api/scans/{repo_id}"): _r("scan:start", REPO),
    ("GET", "/api/scans/{repo_id}"): _r("scan:view", REPO),
    ("POST", "/api/scans/{repo_id}/dast"): _r("scan:start", REPO),
    ("POST", "/api/scans/{repo_id}/diff"): _r("scan:start", REPO),
    ("POST", "/api/scans/{repo_id}/api-scan"): _r("scan:start", REPO),
    ("POST", "/api/scans/{repo_id}/recon"): _r("scan:start", REPO),
    ("POST", "/api/scans/{repo_id}/pentest"): _r("pentest:run", REPO),
    # Reading what a finished run sent is a read of the scan, not a new run (ADR-027).
    ("GET", "/api/scans/{scan_id}/pentest/requests"): _r("scan:view", SCAN),
    ("POST", "/api/scans/{repo_id}/runner-job"): _r("scan:start", REPO),
    ("GET", "/api/scans/detail/{scan_id}"): _r("scan:view", SCAN),
    ("GET", "/api/scans/detail/{scan_id}/coverage"): _r("scan:view", SCAN),
    ("GET", "/api/scans/detail/{scan_id}/attack-chains"): _r("scan:view", SCAN),
    ("GET", "/api/scans/detail/{scan_id}/gate"): _r("scan:view", SCAN),
    ("POST", "/api/scans/detail/{scan_id}/prioritize"): _r("vuln:update", SCAN),
    ("DELETE", "/api/scans/{scan_id}"): _r("scan:delete", SCAN),
    ("POST", "/api/scans/{scan_id}/cancel"): _r("scan:stop", SCAN),
    ("POST", "/api/scans/{scan_id}/verify"): _r("scan:start", SCAN),
    # Findings
    ("GET", "/api/findings"): _r("vuln:view", REPO),
    ("GET", "/api/repositories/{repo_id}/scanner-accuracy"): _r("vuln:view", REPO),
    ("PATCH", "/api/findings/{finding_id}"): _r("vuln:update", FINDING),
    ("GET", "/api/findings/pending-dismissals"): _r("vuln:view", REPO),
    ("POST", "/api/findings/{finding_id}/dismissal-review"): _r("vuln:dismiss_blocking", FINDING),
    ("GET", "/api/findings/{finding_id}/history"): _r("vuln:view", FINDING),
    ("GET", "/api/vulnerabilities/by-id/{vulnerability_id}"): _r("vuln:view", FINDING),
    ("GET", "/api/vulnerabilities/{scan_id}"): _r("vuln:view", SCAN),
    ("GET", "/api/vulnerabilities/{scan_id}/review"): _r("vuln:view", SCAN),
    ("GET", "/api/vulnerabilities/{scan_id}/hidden"): _r("vuln:view", SCAN),
    ("GET", "/api/vulnerabilities/repo/{repo_id}"): _r("vuln:view", REPO),
    ("GET", "/api/quality/{scan_id}"): _r("vuln:view", SCAN),
    ("GET", "/api/quality/repo/{repo_id}"): _r("vuln:view", REPO),
    ("GET", "/api/quality/summary/{scan_id}"): _r("vuln:view", SCAN),
    ("GET", "/api/compliance/{scan_id}"): _r("vuln:view", SCAN),
    ("GET", "/api/compliance/repo/{repo_id}"): _r("vuln:view", REPO),
    ("GET", "/api/compliance/summary/{scan_id}"): _r("vuln:view", SCAN),
    ("GET", "/api/sbom/{repo_id}"): _r("report:view", REPO),
    ("GET", "/api/sbom/{repo_id}/cyclonedx"): _r("report:view", REPO),
    ("GET", "/api/scans/detail/{scan_id}/sarif"): _r("report:view", SCAN),
    ("GET", "/api/scans/detail/{scan_id}/vex"): _r("report:view", SCAN),
    ("POST", "/api/scans/{scan_id}/exports/defectdojo"): _r("report:export", SCAN),
    ("POST", "/api/ai/fix-recommendation"): _r("vuln:update"),
    ("POST", "/api/autofix"): _r("vuln:update"),
    ("GET", "/api/findings/{finding_id}/pull-request"): _r("vuln:view", FINDING),
    ("POST", "/api/findings/{finding_id}/pull-request"): _r("fix:open_pr", FINDING),
    ("GET", "/api/repositories/{repo_id}/fix-pull-requests"): _r("repo:view", REPO),
    ("PUT", "/api/repositories/{repo_id}/fix-pull-requests"): _r("fix:configure", REPO),
    ("GET", "/api/stats/{repo_id}"): _r("scan:view", REPO),
    ("GET", "/api/trends/findings"): _r("vuln:view", REPO),
    ("GET", "/api/trends/top-risk"): _r("vuln:view", REPO),
    ("GET", "/api/trends/owners"): _r("vuln:view", REPO),
    # Reports
    ("POST", "/api/reports/generate"): _r("report:generate"),
    # Test reports (ADR-028): under the repository, so a signed one outlives its scan.
    ("POST", "/api/repositories/{repo_id}/test-reports"): _r("report:generate", REPO),
    ("POST", "/api/repositories/{repo_id}/images/scans"): _r("scan:start", REPO),
    ("GET", "/api/repositories/{repo_id}/images/scans"): _r("scan:view", REPO),
    ("GET", "/api/repositories/{repo_id}/test-reports"): _r("report:view", REPO),
    ("GET", "/api/repositories/{repo_id}/test-reports/{report_id}"): _r("report:view", REPO),
    ("POST", "/api/repositories/{repo_id}/test-reports/{report_id}/sign-off"): _r("report:sign", REPO),
    ("POST", "/api/repositories/{repo_id}/test-reports/{report_id}/void"): _r("report:sign", REPO),
    ("GET", "/api/reports/{scan_id}/html"): _r("report:view", SCAN),
    ("GET", "/api/reports/evidence-pack"): _r("report:export", REPO),
    # Approvals
    ("GET", "/api/approvals"): _r("approval:view", REPO),
    ("POST", "/api/approvals"): _r("approval:create"),
    ("POST", "/api/approvals/{approval_id}/revoke"): _r("approval:revoke"),
    # Settings, integrations, webhooks
    ("GET", "/api/settings"): _r("settings:view"),
    ("GET", "/api/settings/api-keys"): _r("secrets:view"),
    ("POST", "/api/settings/api-keys"): _r("secrets:update"),
    ("POST", "/api/settings/api-keys/verify"): _r("secrets:update"),
    ("GET", "/api/settings/custom-llm"): _r("settings:view"),
    ("POST", "/api/settings/custom-llm/models"): _r("secrets:update"),
    ("PUT", "/api/settings/custom-llm"): _r("secrets:update"),
    ("DELETE", "/api/settings/custom-llm"): _r("secrets:update"),
    ("GET", "/api/ai/providers"): _r("vuln:update"),
    ("GET", "/api/settings/scanners"): _r("self:view"),
    ("GET", "/api/settings/scanners/config"): _r("settings:view"),
    ("PUT", "/api/settings/scanners"): _r("settings:update"),
    ("GET", "/api/settings/ai-scanners"): _r("settings:view"),
    ("POST", "/api/settings/ai-scanners"): _r("settings:update"),
    ("GET", "/api/integrations/git"): _r("repo:view"),
    ("GET", "/api/integrations/git/{provider}/repositories"): _r("repo:create"),
    ("POST", "/api/integrations/git/connect"): _r("secrets:update"),
    ("DELETE", "/api/integrations/git/{provider}"): _r("secrets:update"),
    ("GET", "/api/settings/defectdojo"): _r("settings:view"),
    ("PUT", "/api/settings/defectdojo"): _r("secrets:update"),
    ("DELETE", "/api/settings/defectdojo"): _r("secrets:update"),
    # Notifications and tickets (experimental, ADR-031)
    ("GET", "/api/notifications/destinations"): _r("settings:view"),
    ("POST", "/api/notifications/destinations"): _r("secrets:update"),
    ("PUT", "/api/notifications/destinations/{destination_id}"): _r("secrets:update"),
    ("DELETE", "/api/notifications/destinations/{destination_id}"): _r("secrets:update"),
    ("POST", "/api/notifications/destinations/{destination_id}/test"): _r("secrets:update"),
    ("GET", "/api/notifications/deliveries"): _r("webhook:manage"),
    ("POST", "/api/notifications/deliveries/{delivery_id}/retry"): _r("secrets:update"),
    ("GET", "/api/scans/detail/{scan_id}/notifications"): _r("scan:view", SCAN),
    ("GET", "/api/scans/detail/{scan_id}/tickets"): _r("vuln:view", SCAN),
    ("POST", "/api/findings/{finding_id}/ticket"): _r("ticket:write", FINDING),
    ("DELETE", "/api/findings/{finding_id}/ticket/{link_id}"): _r("ticket:write", FINDING),
    ("GET", "/api/webhooks"): _r("webhook:manage"),
    ("POST", "/api/webhooks"): _r("webhook:manage"),
    ("DELETE", "/api/webhooks/{webhook_id}"): _r("webhook:manage"),
}
