"""The answer stored on a finding, and the words that go with it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from utils.redact_text import redact

REACHABLE, NOT_FOUND, UNKNOWN = "reachable", "not_found", "unknown"
SYMBOL, IMPORT = "symbol", "import"
NOT_PROOF = (
    "This is not proof of safety: imports worked out at run time, plugins loaded by name, "
    "command-line use and use by other packages are not seen."
)


@dataclass(frozen=True)
class Evidence:
    file: str
    line: int
    text: str

    def as_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line, "text": redact(self.text[:200])}


def answer(
    status: str,
    reason: str,
    *,
    basis: str | None = None,
    evidence: Evidence | None = None,
    looked_for: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "status": status,
        "basis": basis,
        "reason": reason if status != NOT_FOUND else f"{reason} {NOT_PROOF}",
        "evidence": evidence.as_dict() if evidence else None,
        "looked_for": list(looked_for)[:8],
        "method": "imports",
    }
