"""
False Positive Filter - Reduces noise from multiple scanners
Implements intelligent filtering to minimize false positives
"""

import logging
from typing import List, Dict, Optional

from engines.triage.exact_dedup import fingerprint as _create_fingerprint, merge_exact
from engines.triage.hidden import removed

logger = logging.getLogger(__name__)


def _normalize_severity(severity_value, default="medium"):
    """Normalize severity value (handle string, list, or other types)"""
    if isinstance(severity_value, list):
        return severity_value[0].lower() if severity_value else default
    elif isinstance(severity_value, str):
        return severity_value.lower()
    else:
        return default


def filter_false_positives(
    issues: List[Dict],
    confidence_threshold: str = "medium",
    enable_deduplication: bool = True,
    enable_context_filtering: bool = True,
    dropped: Optional[List[Dict]] = None,
) -> List[Dict]:
    """
    Filter false positives using multiple strategies

    Args:
        issues: List of vulnerability/issue dictionaries
        confidence_threshold: "low", "medium", or "high" - minimum confidence to include
        enable_deduplication: Remove duplicate findings
        enable_context_filtering: Filter based on file context (tests, examples, etc.)
        dropped: Receives everything taken out, with the stage and the reason

    Returns:
        Filtered list of issues
    """
    filtered = issues

    # Step 1: Context-based filtering (test files, examples, etc.)
    if enable_context_filtering:
        noise = [issue for issue in filtered if _is_likely_false_positive(issue)]
        if dropped is not None:
            why = "third-party or generated code, or a style-only rule"
            dropped.extend(removed(issue, "path_filter", why) for issue in noise)
        filtered = [issue for issue in filtered if not _is_likely_false_positive(issue)]
        logger.info(f"Context filtering: {len(issues)} → {len(filtered)} issues")

    # Step 2: Deduplication and confidence scoring
    if enable_deduplication:
        filtered = merge_exact(filtered, dropped)
        logger.info(f"After deduplication: {len(filtered)} unique issues")

    # Step 3: Apply confidence threshold (but NEVER filter critical/high severity)
    threshold_map = {"low": 0.0, "medium": 0.4, "high": 0.65}  # Lowered thresholds to be safer
    min_confidence = threshold_map.get(confidence_threshold, 0.4)
    unsure = [
        issue for issue in filtered
        if issue.get('confidence_score', 0.5) < min_confidence
        and _normalize_severity(issue.get('severity', '')) not in ['critical', 'high']  # Always keep critical/high
    ]
    if dropped is not None:
        dropped.extend(removed(issue, "low_confidence", "the scanners' confidence is too low") for issue in unsure)
    filtered = [issue for issue in filtered if not any(issue is other for other in unsure)]
    logger.info(f"After confidence threshold ({confidence_threshold}): {len(filtered)} issues")

    return filtered


def _safe_lower(value, default=""):
    """Safely convert a value to lowercase string"""
    if isinstance(value, list):
        return value[0].lower() if value else default
    elif isinstance(value, str):
        return value.lower()
    else:
        return default


def _is_likely_false_positive(issue: Dict) -> bool:
    """
    Check if issue is likely a false positive based on context.

    IMPORTANT: This function is CONSERVATIVE - when in doubt, we do NOT filter.
    Real vulnerabilities should never be hidden from users.
    """
    file_path = _safe_lower(issue.get('file_path', ''))
    category = _safe_lower(issue.get('category', ''))
    severity = _normalize_severity(issue.get('severity', ''))
    detected_by = _safe_lower(issue.get('detected_by', ''))
    title = _safe_lower(issue.get('title', ''))

    # RULE 0: NEVER filter critical or high severity issues - they require human review
    if severity in ['critical', 'high']:
        return False  # Always show critical/high issues

    # RULE 1: NEVER filter security-sensitive categories regardless of location
    security_categories = [
        'secret', 'credential', 'password', 'api_key', 'token', 'private_key',
        'sql injection', 'sqli', 'command injection', 'rce', 'remote code',
        'xss', 'cross-site', 'csrf', 'ssrf', 'path traversal', 'lfi', 'rfi',
        'deserialization', 'xxe', 'authentication', 'authorization', 'crypto',
        'cve-', 'cwe-'
    ]
    if any(sec_cat in category or sec_cat in title for sec_cat in security_categories):
        return False  # Always show security issues

    # Filter 1: Dependency directories only (these are third-party code, not user's responsibility)
    dependency_dirs = ['node_modules/', 'vendor/', 'venv/', '.venv/', '__pycache__/', '.git/']
    if any(dep_dir in file_path for dep_dir in dependency_dirs):
        return True  # Third-party code - safe to filter

    # Filter 2: Build artifacts (generated code, not source)
    build_dirs = ['/dist/', '/build/', '/out/', '/.next/', '/__generated__/']
    if any(build_dir in file_path for build_dir in build_dirs):
        return True  # Generated code - safe to filter

    # Filter 3: Only filter STYLE issues (not security) from linters in LOW severity
    if detected_by in ['pylint', 'flake8', 'eslint'] and severity == 'low':
        # Only filter pure style/formatting issues
        pure_style_categories = ['line-too-long', 'trailing-whitespace', 'missing-docstring',
                                  'invalid-name', 'missing-final-newline', 'indent', 'whitespace',
                                  'blank-line', 'import-order']
        if any(style in category for style in pure_style_categories):
            return True  # Pure style issues - safe to filter

    # Filter 4: Complexity metrics in documentation files only
    if any(file_path.endswith(ext) for ext in ['.md', '.txt', '.rst', '.adoc']):
        if 'complexity' in category or 'maintainability' in category:
            return True  # Complexity in docs - safe to filter

    # DEFAULT: Do NOT filter - show the issue to the user
    return False


def get_filter_stats(original_count: int, filtered_count: int) -> Dict:
    """
    Get statistics about filtering effectiveness
    """
    reduction_count = original_count - filtered_count
    reduction_percent = (reduction_count / original_count * 100) if original_count > 0 else 0

    return {
        'original_count': original_count,
        'filtered_count': filtered_count,
        'reduction_count': reduction_count,
        'reduction_percent': round(reduction_percent, 1),
        'false_positive_rate_estimate': f"{round(reduction_percent, 1)}%"
    }
