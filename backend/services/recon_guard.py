"""Allowlist validation for scope-locked Nuclei recon templates."""

from __future__ import annotations

from services.target_guard import TargetGuardError

ALLOWED_NUCLEI_TEMPLATE_PREFIXES: tuple[str, ...] = (
    "http/misconfiguration/",
    "http/exposures/",
    "http/technologies/",
    "ssl/",
)


def validate_nuclei_templates(templates: list[str] | None) -> list[str]:
    """Ensure requested Nuclei templates are non-destructive and allowlisted."""
    if not templates:
        return ["http/technologies/", "http/misconfiguration/", "http/exposures/"]

    validated: list[str] = []
    for tpl in templates:
        cleaned = tpl.strip()
        if not cleaned or ".." in cleaned or cleaned.startswith("/"):
            raise TargetGuardError(f"Invalid Nuclei template path: {tpl!r}")
        if not cleaned.startswith(ALLOWED_NUCLEI_TEMPLATE_PREFIXES):
            raise TargetGuardError(
                f"Nuclei template {tpl!r} is not in the safe allowlist {ALLOWED_NUCLEI_TEMPLATE_PREFIXES}"
            )
        validated.append(cleaned)
    return validated
