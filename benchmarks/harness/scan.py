"""Run the requested scanners over one target and derive the product view."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from .engine_result import EngineResult, done, failed, not_run
from .scanners import SCANNERS, product_triage, split_problems

# After ``.scanners``, which puts backend/ on the import path.
from scanners.problems import start_collecting  # noqa: E402, I001

logger = logging.getLogger("benchmark")

PRODUCT = "fortknoxx"
BASE_ENGINES = ("semgrep", "bandit", "gosec")
# Part of the product only when named, because it is off by default there too.
OPT_IN = ("cross_file",)


@dataclass
class ScanOutcome:
    engines: list[EngineResult] = field(default_factory=list)
    # The base engines' findings before the verifier: what the soundness check compares against.
    raw: list[dict] = field(default_factory=list)


def _product(base: dict[str, EngineResult], target: Path) -> tuple[EngineResult, list[dict]]:
    broken = [r for r in base.values() if r.status == "failed"]
    if broken:
        return failed(PRODUCT, "; ".join(f"{r.name}: {r.reason}" for r in broken)), []
    union = [
        {**p, "engine": name, "scanner": PRODUCT} for name, r in base.items() for p in r.predictions
    ]
    if all(r.status == "not_run" for r in base.values()):
        return not_run(PRODUCT, "no engine applies to this target"), []
    problems = start_collecting()
    try:
        preds = product_triage(union, target)
    except Exception as exc:  # recorded as a failed run, with the traceback in the log
        logger.exception("product triage failed on %s", target)
        return failed(PRODUCT, f"the verification stage raised: {exc!r}"), []
    fatal, gaps = split_problems(problems)
    if fatal:
        return failed(PRODUCT, fatal[0]), []
    return done(PRODUCT, preds, [w for r in base.values() for w in r.warnings] + gaps), union


def scan(target: Path, scanners: list[str]) -> ScanOutcome:
    """Run each base engine at most once; derive ``fortknoxx`` from them."""
    needed = {s for s in scanners if s in BASE_ENGINES + OPT_IN}
    if PRODUCT in scanners:
        needed |= set(BASE_ENGINES)
    base = {name: SCANNERS[name](target) for name in sorted(needed)}
    out = ScanOutcome()
    for name in scanners:
        if name == PRODUCT:
            result, out.raw = _product(base, target)
        elif name in base:
            result = base[name]
        else:
            result = failed(name, f"unknown scanner '{name}'")
        out.engines.append(result)
    return out
