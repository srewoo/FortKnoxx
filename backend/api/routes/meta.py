"""Read-only reference data: OWASP categories and the active scan limits."""

from __future__ import annotations

from fastapi import APIRouter

from services.owasp import OWASP_CATEGORIES
from utils.scan_limits import get_scan_limits

router = APIRouter(tags=["meta"])


@router.get("/owasp/categories")
async def get_owasp_categories() -> dict:
    return OWASP_CATEGORIES


@router.get("/scan-limits")
async def get_current_scan_limits() -> dict:
    """Limits for large repositories. Set via SCAN_* environment variables
    (SCAN_MAX_FILES_AI, SCAN_SCANNER_TIMEOUT, SCAN_TOTAL_TIMEOUT, ...)."""
    limits = get_scan_limits()
    return {
        "file_limits": {
            "max_files_for_ai_scan": limits.max_files_for_ai_scan,
            "max_file_size_kb": limits.max_file_size_kb,
            "max_total_repo_size_mb": limits.max_total_repo_size_mb,
        },
        "timeout_limits": {
            "scanner_timeout_seconds": limits.scanner_timeout,
            "ai_scanner_timeout_seconds": limits.ai_scanner_timeout,
            "clone_timeout_seconds": limits.clone_timeout,
            "total_scan_timeout_seconds": limits.total_scan_timeout,
        },
        "llm_limits": {
            "max_vulnerabilities_for_ai_analysis": limits.max_vulnerabilities_for_ai_analysis,
            "batch_size": limits.llm_batch_size,
            "request_timeout_seconds": limits.llm_request_timeout,
            "max_code_snippet_chars": limits.max_code_snippet_chars,
            "max_description_chars": limits.max_description_chars,
        },
        "priority_settings": {
            "prioritize_security_files": limits.prioritize_security_files,
            "skip_test_files_for_ai": limits.skip_test_files_for_ai,
            "skip_vendor_dirs": limits.skip_vendor_dirs,
        },
    }
