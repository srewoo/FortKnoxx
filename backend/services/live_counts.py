"""The numbers a live or agent scan stores about its findings.

Severity counts follow the rule of code scans: findings held for review are
counted apart. No score is written: a health score is defined for code scans only.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

# Scans of a running application or of an image: they carry severity counts but no health score.
UNSCORED_SCAN_TYPES = frozenset({"dast", "api_schemathesis", "recon_nuclei", "pentest", "image"})

_LEVELS = ("critical", "high", "medium", "low")
_NEEDS_REVIEW = "needs_review"


def finding_counts(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    rows = list(findings)
    confirmed = [f for f in rows if f.get("triage_tier") != _NEEDS_REVIEW]
    by_level = Counter(str(f.get("severity") or "").lower() for f in confirmed)
    return {
        "vulnerabilities_count": len(confirmed),
        "review_count": len(rows) - len(confirmed),
        **{f"{level}_count": by_level.get(level, 0) for level in _LEVELS},
    }
