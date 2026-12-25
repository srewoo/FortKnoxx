"""How one engine ended. A benchmark number means nothing without it."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

# Worst first: merging several targets keeps the worst status an engine reached.
_SEVERITY = ("failed", "partial", "completed", "not_run")


@dataclass
class EngineResult:
    name: str
    status: str  # completed | partial | failed | not_run
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    predictions: list[dict] = field(default_factory=list)

    def record(self) -> dict:
        """What goes into the result file."""
        return {"name": self.name, "status": self.status, "reason": self.reason, "warnings": self.warnings}


def done(name: str, predictions: list[dict], warnings: list[str] | None = None) -> EngineResult:
    return EngineResult(name, "partial" if warnings else "completed", warnings=warnings or [], predictions=predictions)


def failed(name: str, reason: str) -> EngineResult:
    return EngineResult(name, "failed", reason=reason)


def not_run(name: str, reason: str) -> EngineResult:
    return EngineResult(name, "not_run", reason=reason)


def merge(results: Iterable[EngineResult]) -> list[EngineResult]:
    """One result per engine across all scanned targets."""
    grouped: dict[str, list[EngineResult]] = {}
    for result in results:
        grouped.setdefault(result.name, []).append(result)
    merged = []
    for name, parts in grouped.items():
        worst = min(parts, key=lambda r: _SEVERITY.index(r.status))
        merged.append(
            EngineResult(
                name,
                worst.status,
                reason=worst.reason,
                warnings=list(dict.fromkeys(w for r in parts for w in r.warnings)),
                predictions=[p for r in parts for p in r.predictions],
            )
        )
    return merged
