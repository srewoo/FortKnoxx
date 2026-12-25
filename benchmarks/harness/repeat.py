"""Spread of the headline metrics, and the soundness figure, over repeated runs of one dataset."""

from __future__ import annotations

from statistics import median

from .measure import Measurement

_METRICS = ("precision", "precision_strict", "recall", "fp_rate")


def combined_soundness(measurements: list[Measurement]) -> dict:
    """Every case any run removed: a published figure must not hide an earlier run's violation."""
    found = [m.soundness for m in measurements]
    unchecked = next((s for s in found if not s.get("checked")), None)
    if unchecked:
        return unchecked
    cases = sorted({case for s in found for case in s["case_ids"]})
    return {"checked": True, "violations": len(cases), "case_ids": cases}


def summarise(measurements: list[Measurement]) -> dict:
    per_run = [{"overall": [r.to_dict() for r in m.overall], "soundness": m.soundness} for m in measurements]
    values: dict[str, dict[str, list[float]]] = {}
    for run in per_run:
        for row in run["overall"]:
            for name in _METRICS:
                values.setdefault(row["scanner"], {}).setdefault(name, []).append(row[name])
    spread = {
        scanner: {n: {"min": min(v), "median": median(v), "max": max(v)} for n, v in metrics.items()}
        for scanner, metrics in values.items()
    }
    return {"runs": len(measurements), "spread": spread, "per_run": per_run}
