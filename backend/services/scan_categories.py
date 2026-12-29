"""Category-scoped scans: secrets / dependencies / iac / container / sast.

Backs the MCP ``scan_secrets``, ``scan_dependencies``, ``scan_iac`` and
``scan_container`` tools (SIE spec §8.2). Like tiers, a category filter only
*removes* scanners for one scan; it never enables one the user turned off.
Each category names the scanners it cannot be complete without, so a secrets
scan with Gitleaks missing ends PARTIAL instead of reporting "no secrets".
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

CATEGORY_FLAGS: dict[str, frozenset[str]] = {
    "sast": frozenset(
        {
            "enable_semgrep",
            "enable_bandit",
            "enable_eslint",
            "enable_brakeman",
            "enable_njsscan",
            "enable_cross_file",
            "enable_codeql",
            "enable_gosec",
            "enable_spotbugs",
            "enable_pyre",
            "enable_horusec",
        }
    ),
    "secrets": frozenset({"enable_gitleaks", "enable_trufflehog"}),
    "dependencies": frozenset(
        {
            "enable_trivy",
            "enable_grype",
            "enable_osv_scanner",
            "enable_pip_audit",
            "enable_npm_audit",
            "enable_snyk",
            "enable_syft",
            "enable_cyclonedx",
            "enable_license_scanner",
        }
    ),
    "iac": frozenset({"enable_checkov", "enable_kics", "enable_kubescape", "enable_hadolint"}),
    "container": frozenset({"enable_trivy", "enable_grype", "enable_hadolint", "enable_kics"}),
}

CATEGORY_REQUIRED: dict[str, tuple[str, ...]] = {
    "sast": ("semgrep",),
    "secrets": ("gitleaks",),
    "dependencies": ("trivy",),
    "iac": ("checkov",),
    "container": ("trivy",),
}


class UnknownCategoryError(ValueError):
    pass


def parse_categories(raw: str | Iterable[str] | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    cats = tuple(sorted({c.strip().lower() for c in items if c and c.strip()}))
    unknown = set(cats) - CATEGORY_FLAGS.keys()
    if unknown:
        raise UnknownCategoryError(f"Unknown scan categories {sorted(unknown)}; expected {sorted(CATEGORY_FLAGS)}")
    return cats


def required_for(categories: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted({s for c in categories for s in CATEGORY_REQUIRED[c]}))


def apply_categories(scanner_settings: Any, categories: Iterable[str]) -> Any:
    """Return a copy of ``scanner_settings`` with every scanner outside ``categories`` off."""
    cats = tuple(categories)
    if not cats:
        return scanner_settings
    keep = frozenset().union(*(CATEGORY_FLAGS[c] for c in cats))
    scoped = scanner_settings.model_copy(deep=True)
    for name in type(scoped).model_fields:
        if name.startswith("enable_") and name not in keep and getattr(scoped, name, False):
            setattr(scoped, name, False)
    return scoped
