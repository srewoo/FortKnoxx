"""Repository (static) scanners: SAST, secrets, dependencies, IaC, quality."""

from __future__ import annotations

import shutil
from collections.abc import Callable

from scanners import (
    api_fuzzer_scanner,
    brakeman_scanner,
    cross_file,
    gosec_scanner,
    horusec_scanner,
    njsscan_scanner,
    nuclei_scanner,
    pyre_scanner,
    snyk_scanner,
    spotbugs_scanner,
    zap_scanner,
)
from scanners.agent_skill_scanner import AgentSkillScanner
from scanners.bandit_scanner import BanditScanner
from scanners.ci_workflow_scanner import CIWorkflowScanner
from scanners.codeql_scanner import CodeQLScanner
from scanners.compliance.npm_audit_scanner import NpmAuditScanner
from scanners.compliance.pip_audit_scanner import PipAuditScanner
from scanners.compliance.syft_scanner import SyftScanner
from scanners.dependency_confusion_scanner import DependencyConfusionScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.grype_scanner import GrypeScanner
from scanners.kics_scanner import KICSScanner
from scanners.kubescape_scanner import KubescapeScanner
from scanners.osv_scanner import OSVScanner
from scanners.quality import pydeps_scanner, sqlfluff_scanner
from scanners.quality.flake8_scanner import Flake8Scanner
from scanners.quality.hadolint_scanner import HadolintScanner
from scanners.quality.pylint_scanner import PylintScanner
from scanners.quality.radon_scanner import RadonScanner
from scanners.quality.shellcheck_scanner import ShellCheckScanner
from scanners.trufflehog_scanner import TruffleHogScanner

from .core_runners import (
    resolve_semgrep,
    run_checkov_scan,
    run_gitleaks_scan,
    run_semgrep_scan,
    run_trivy_scan,
    semgrep_candidates,
)
from .spec import DEFAULT_TIMEOUT_S, ScannerSpec, instance_available
from .tracking import ScanContext


def _on_path(binary: str):
    """Install probe for a CLI looked up on PATH."""
    return lambda: shutil.which(binary) is not None


async def _syft(ctx: ScanContext) -> list:
    scanner = SyftScanner()
    issues = await scanner.scan(ctx.repo_path)
    ctx.cyclonedx = scanner.cyclonedx
    return issues


def _cls(name: str, flag: str, cls: type, timeout: int = DEFAULT_TIMEOUT_S) -> ScannerSpec:
    """Class-based scanner with ``scan(repo_path)`` and ``async is_available()``."""
    return ScannerSpec(
        name, flag, lambda ctx: cls().scan(ctx.repo_path), timeout=timeout, available=instance_available(cls)
    )


def _mod(name: str, flag: str, module, probe: str | Callable[[], bool] | None = None) -> ScannerSpec:
    """Module-level scanner with ``async scan(repo_path)`` and an optional install probe."""
    available = getattr(module, probe) if isinstance(probe, str) else probe
    return ScannerSpec(name, flag, lambda ctx: module.scan(ctx.repo_path), available=available)


async def _cross_file(ctx: ScanContext) -> list:
    findings, summary = await cross_file.scan(ctx.repo_path)
    ctx.cross_file = summary.model_dump()
    return findings


def _dependency_confusion(ctx: ScanContext):
    return DependencyConfusionScanner().scan(
        ctx.repo_path,
        registry_lookup=ctx.settings.dependency_confusion_registry_lookup,
        mirrors=ctx.settings.dependency_confusion_mirrors,
    )


def _snyk(ctx: ScanContext):
    return snyk_scanner.scan(ctx.repo_path, snyk_token=ctx.api_keys.get("snyk_token"))


STATIC_SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        "semgrep",
        "enable_semgrep",
        lambda ctx: run_semgrep_scan(ctx.repo_path, ctx.semgrep_large_files),
        timeout=1800,
        available=lambda: resolve_semgrep() is not None,
        installed=lambda: bool(semgrep_candidates()),
    ),
    ScannerSpec(
        "cross_file",
        "enable_cross_file",
        _cross_file,
        # Its own budget ends first, so it can still report what it got.
        timeout=cross_file.budget_s() + 60,
        # No install probe on purpose: switched on without its engine, it fails the scan.
        precondition=lambda ctx: cross_file.skip_reason(ctx.repo_path),
    ),
    ScannerSpec(
        "gitleaks",
        "enable_gitleaks",
        lambda ctx: run_gitleaks_scan(ctx.repo_path),
        timeout=600,
        available=_on_path("gitleaks"),
    ),
    ScannerSpec(
        "trivy",
        "enable_trivy",
        lambda ctx: run_trivy_scan(ctx.repo_path),
        timeout=900,
        available=_on_path("trivy"),
    ),
    ScannerSpec(
        "checkov",
        "enable_checkov",
        lambda ctx: run_checkov_scan(ctx.repo_path),
        timeout=900,
        available=_on_path("checkov"),
    ),
    _cls("bandit", "enable_bandit", BanditScanner, 900),
    ScannerSpec(
        "trufflehog",
        "enable_trufflehog",
        lambda ctx: TruffleHogScanner().scan(ctx.repo_path, scan_history=True),
        timeout=900,
        available=instance_available(TruffleHogScanner),
    ),
    _cls("grype", "enable_grype", GrypeScanner, 900),
    _cls("kics", "enable_kics", KICSScanner, 900),
    _cls("kubescape", "enable_kubescape", KubescapeScanner, 900),
    ScannerSpec(
        "agent_skill_scanner",
        "enable_agent_skill_scanner",
        lambda ctx: AgentSkillScanner().scan(ctx.repo_path),
        timeout=600,
    ),
    ScannerSpec(
        "ci_workflow_scanner",
        "enable_ci_workflow_scanner",
        lambda ctx: CIWorkflowScanner().scan(ctx.repo_path),
        timeout=600,
    ),
    ScannerSpec(
        "dependency_confusion_scanner",
        "enable_dependency_confusion_scanner",
        _dependency_confusion,
        timeout=600,
    ),
    _cls("eslint", "enable_eslint", ESLintSecurityScanner),
    _mod("brakeman", "enable_brakeman", brakeman_scanner, "_is_brakeman_installed"),
    _mod("njsscan", "enable_njsscan", njsscan_scanner, "_is_njsscan_installed"),
    _cls("pylint", "enable_pylint", PylintScanner),
    _cls("flake8", "enable_flake8", Flake8Scanner),
    _cls("radon", "enable_radon", RadonScanner),
    _cls("shellcheck", "enable_shellcheck", ShellCheckScanner),
    _cls("hadolint", "enable_hadolint", HadolintScanner),
    _mod("sqlfluff", "enable_sqlfluff", sqlfluff_scanner, _on_path("sqlfluff")),
    _mod("pydeps", "enable_pydeps", pydeps_scanner, _on_path("pydeps")),
    _mod("nuclei", "enable_nuclei", nuclei_scanner, lambda: nuclei_scanner._nuclei_binary() is not None),
    # CodeQL builds a multi-minute database; bounded by the AI/runtime timeout.
    ScannerSpec(
        "codeql",
        "enable_codeql",
        lambda ctx: CodeQLScanner().scan(ctx.repo_path),
        timeout=None,
        available=instance_available(CodeQLScanner),
    ),
    ScannerSpec("snyk", "enable_snyk", _snyk, available=snyk_scanner._is_snyk_installed),
    _mod("gosec", "enable_gosec", gosec_scanner, "_is_gosec_installed"),
    _mod("spotbugs", "enable_spotbugs", spotbugs_scanner, "_is_spotbugs_installed"),
    _mod("pyre", "enable_pyre", pyre_scanner, "_is_pyre_installed"),
    _mod("zap", "enable_zap", zap_scanner, "_is_zap_installed"),
    _mod("api_fuzzer", "enable_api_fuzzer", api_fuzzer_scanner),
    _mod("horusec", "enable_horusec", horusec_scanner, "_is_horusec_installed"),
)

COMPLIANCE_SCANNERS: tuple[ScannerSpec, ...] = (
    _cls("pip_audit", "enable_pip_audit", PipAuditScanner),
    _cls("npm_audit", "enable_npm_audit", NpmAuditScanner),
    _cls("osv_scanner", "enable_osv_scanner", OSVScanner),
    ScannerSpec("syft", "enable_syft", _syft, available=instance_available(SyftScanner)),
)
