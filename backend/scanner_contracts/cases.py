"""Contract cases: for each scanner, a known-vulnerable repo and what must be found.

Expectations are deliberately loose ("at least one finding in this file whose
title or rule mentions one of these words") so a tool upgrade that renames a
rule doesn't break the build, while a wrapper that silently returns nothing
always does. Exact outputs are written as artifacts for diffing, not asserted.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import fixtures as F

RADON_COMPLEX = (
    "def grade(x):\n"
    + "".join(f"    {'if' if i == 0 else 'elif'} x == {i}:\n        return {i}\n" for i in range(14))
    + "    return -1\n"
)


@dataclass(frozen=True)
class Case:
    scanner: str
    files: dict[str, str]
    file_hint: str  # substring of the expected finding's file_path
    keywords: tuple[str, ...] = ()  # any one must appear in title/description/rule_id (case-insensitive)
    min_findings: int = 1
    git: bool = False  # initialise a git repo with one commit
    requires_env: tuple[str, ...] = ()  # e.g. a token the tool needs
    network: bool = False  # needs a vulnerability database or registry
    bucket: str = "vulnerabilities"  # aggregator list the findings land in
    notes: str = field(default="", compare=False)
    # "VARIABLE:name" for a scanner with no install probe: where its program is looked for.
    binary: str = ""


CASES: tuple[Case, ...] = (
    Case("semgrep", {"app.py": F.FLASK_SQLI}, "app.py", ("sql", "injection", "formatted")),
    Case(
        "cross_file",
        {"views.py": F.CROSS_FILE_VIEWS, "repo.py": F.CROSS_FILE_REPO},
        "repo.py",
        ("sql",),
        binary="FORTKNOXX_OPENGREP_BIN:opengrep",
    ),
    Case("bandit", {"util.py": F.PY_SHELL}, "util.py", ("shell", "pickle", "yaml")),
    Case("gitleaks", {"config.env": F.SECRETS}, "config.env", ("secret", "token", "key")),
    Case("trufflehog", {"config.env": F.SECRETS}, "config.env", ("secret", "github", "aws"), git=True),
    Case(
        "trivy", {"requirements.txt": F.VULN_REQUIREMENTS}, "", ("django", "requests", "yaml"), network=True
    ),
    Case(
        "grype",
        {"requirements.txt": F.VULN_REQUIREMENTS},
        "requirements",
        ("django", "requests"),
        network=True,
    ),
    Case("checkov", {"main.tf": F.TERRAFORM_S3}, "main.tf", ("s3", "security group", "ingress", "acl")),
    Case("kics", {"main.tf": F.TERRAFORM_S3}, "main.tf", ("s3", "security group", "public")),
    Case("kubescape", {"pod.yaml": F.K8S_POD}, "pod.yaml", ("privileged", "container")),
    Case("eslint", {"server.js": F.NODE_EXEC}, "server.js", ("child_process", "eval")),
    Case("njsscan", {"server.js": F.NODE_EXEC}, "server.js", ("exec", "eval")),
    Case("pylint", {"quality.py": F.PY_QUALITY}, "quality.py", ("unused", "import"), bucket="quality_issues"),
    Case(
        "flake8",
        {"quality.py": F.PY_QUALITY},
        "quality.py",
        ("f401", "e401", "pyflakes", "import"),
        bucket="quality_issues",
    ),
    Case("radon", {"grade.py": RADON_COMPLEX}, "grade.py", ("complex",), bucket="quality_issues"),
    Case(
        "shellcheck",
        {"deploy.sh": F.SHELL_SCRIPT},
        "deploy.sh",
        ("sc2115", "sc2086", "sc2046"),
        bucket="quality_issues",
    ),
    Case(
        "hadolint",
        {"Dockerfile": F.DOCKERFILE},
        "Dockerfile",
        ("dl3007", "dl3008", "dl3020"),
        bucket="quality_issues",
    ),
    Case("sqlfluff", {"query.sql": F.SQL_FILE}, "query.sql", ("sql",), bucket="quality_issues"),
    Case(
        "gosec", {"main.go": F.GO_MAIN, "go.mod": F.GO_MOD}, "main.go", ("sql", "subprocess", "g204", "g202")
    ),
    Case(
        "snyk",
        {"package.json": F.PACKAGE_JSON, "package-lock.json": F.PACKAGE_LOCK},
        "",
        ("lodash",),
        requires_env=("SNYK_TOKEN",),
        network=True,
    ),
    Case("pyre", {"app.py": F.FLASK_SQLI}, "app.py", ("python type", "import")),
    Case("api_fuzzer", {"app.py": F.FLASK_SQLI}, "app.py", ("rate limit", "api")),
    Case("horusec", {"config.env": F.SECRETS}, "config.env", ("leak", "secret", "key")),
    Case("pip_audit", {"requirements.txt": F.VULN_REQUIREMENTS}, "requirements", ("django",), network=True),
    Case(
        "npm_audit",
        {"package.json": F.PACKAGE_JSON, "package-lock.json": F.PACKAGE_LOCK},
        "package",
        ("lodash", "minimist"),
        network=True,
    ),
    Case(
        "osv_scanner",
        {"requirements.txt": F.VULN_REQUIREMENTS},
        "requirements",
        ("django", "pyyaml"),
        network=True,
    ),
    Case(
        "syft",
        {"requirements.txt": F.VULN_REQUIREMENTS},
        "",
        ("license", "django"),
        bucket="compliance_issues",
    ),
    Case(
        "ci_workflow_scanner",
        {".github/workflows/pr.yml": F.GITHUB_WORKFLOW},
        "pr.yml",
        ("pull_request_target", "injection", "mutable"),
    ),
    Case(
        "dependency_confusion_scanner",
        {"requirements.txt": "--extra-index-url https://pypi.internal.example/simple\nacme-auth==1.0\n"},
        "requirements.txt",
        ("extra-index-url", "dependency confusion"),
    ),
    Case("agent_skill_scanner", {".mcp.json": F.MCP_CONFIG}, ".mcp.json", ("mcp", "shell")),
    Case("auth_scanner", {"auth_app.py": F.AUTH_FLASK}, "auth_app.py", ("secret", "jwt", "signature")),
)

# Default-on scanners with no contract case yet, and why. tests/test_scanner_canary.py
# keeps this and engines/feature_tiers.PENDING_CONTRACT in sync.
NO_CONTRACT_YET: dict[str, str] = {
    "brakeman": "needs a Ruby toolchain in the contract image",
    "spotbugs": "needs compiled .class files; fixture must build Java first",
    "pydeps": "reports only import cycles; architecture lint, not security",
    "business_logic": "heuristic engine; no known-positive fixture yet",
}


def by_scanner() -> dict[str, Case]:
    return {c.scanner: c for c in CASES}
