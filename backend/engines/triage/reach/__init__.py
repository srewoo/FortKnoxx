"""Does the scanned code import a vulnerable Python or npm package? (ADR-033)

Three answers, none of which hides a finding: ``reachable``, ``not_found``
(no import was found, which is not proof of safety) and ``unknown``.
"""

from .apply import apply_import_reachability

__all__ = ["apply_import_reachability"]
